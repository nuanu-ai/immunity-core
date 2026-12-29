use super::*;

#[test]
fn only_a_file_named_as_a_collector_names_one_is_a_log_file_and_names_sort_as_written() {
    // A file in the log folder is the collector's only in an exact form a collector writes,
    // of a real date and time; any other is never read, and a place can name no other. An
    // earlier collector's files, named by the hour, come before a later one's, and a later
    // one's go by run, then by start.
    let old = key_of("exec-20261004T00.jsonl").unwrap();
    assert_eq!(
        old,
        Key {
            run: 0,
            at: 2026100400
        }
    );
    assert_eq!(
        key_of("exec-20261231T23.jsonl"),
        Some(Key {
            run: 0,
            at: 2026123123
        })
    );
    let new = "exec-20261004T093012-20261004T090000.jsonl";
    let k = key_of(new).unwrap();
    assert_eq!(
        k,
        Key {
            run: 20261004093012,
            at: 20261004090000
        }
    );
    let later_in_run = key_of("exec-20261004T093012-20261004T094511.jsonl").unwrap();
    let next_run = key_of("exec-20261004T100002-20261004T100000.jsonl").unwrap();
    let leap = key_of("exec-20261231T235960-20261231T235960.jsonl").unwrap();
    assert!(old < k && k < later_in_run && later_in_run < next_run && next_run < leap);
    for bad in [
        "exec-20261004T24.jsonl",
        "exec-20261304T00.jsonl",
        "exec-20260004T00.jsonl",
        "exec-20261000T00.jsonl",
        "exec-20261032T00.jsonl",
        "exec-2026100T00.jsonl",
        "exec-202610040T00.jsonl",
        "exec-20261004X00.jsonl",
        "exec-20261004T00.jsonl.bak",
        "exec-20261004T00.json",
        "Exec-20261004T00.jsonl",
        "exec-zz.jsonl",
        "exec-2026100\u{0663}T00.jsonl",
        "exec-../../x.jsonl",
        "exec-20261004T093012-20261004T096000.jsonl",
        "exec-20261004T093012-20261004T090061.jsonl",
        "exec-20261004T243012-20261004T090000.jsonl",
        "exec-20261004T093012_20261004T090000.jsonl",
        "exec-20261004T093012-20261004T09000.jsonl",
        "exec-20261004T093012-20261004X090000.jsonl",
        "exec-20261004T093012-20261004T090000-.jsonl",
        "exec-20261004T09301-220261004T090000.jsonl",
    ] {
        assert_eq!(key_of(bad), None, "{bad}");
    }
}

#[test]
fn an_event_s_time_is_read_to_the_nanosecond_as_eslogger_writes_it_and_no_other_form_is_guessed() {
    // The log gives RFC 3339 in UTC with a fraction of a second; a form it does not write
    // is left absent rather than read as some other time.
    assert_eq!(
        instant("2026-10-04T00:00:02.000002Z"),
        Some((1_791_072_002, 2_000))
    );
    assert_eq!(instant("2026-10-04T00:00:02Z"), Some((1_791_072_002, 0)));
    assert_eq!(
        instant("1970-01-01T00:00:00.123456789Z"),
        Some((0, 123_456_789))
    );
    assert_eq!(
        instant("2026-10-04T00:00:02.5Z"),
        Some((1_791_072_002, 500_000_000))
    );
    for bad in [
        "2026-10-04T00:00:02.0000000001Z",
        "2026-10-04T00:00:02.Z",
        "2026-10-04T00:00:02.00a002Z",
        "2026-10-04T00:00:02+03:00",
        "2026-10-04T00:00:02",
        "2026-10-04 00:00:02Z",
        "2026-10-04T00:00:2xZ",
        "2026-10-04T00:00:2\0Z",
        "2026-13-04T00:00:02Z",
        "",
    ] {
        assert_eq!(instant(bad), None, "{bad}");
    }
}

#[test]
fn an_audit_token_is_read_as_an_object_and_as_the_eight_words_of_audit_token_t() {
    // Between builds eslogger has written the same field in both forms; reading one alone
    // would fail every reading on a Mac that writes the other.
    for token in [OBJECT, LIST] {
        let Ok(Line::Exec {
            seq: 7,
            version: Some(10),
            start: s,
        }) = line(exec(7, token).as_bytes())
        else {
            panic!("{token}");
        };
        assert_eq!(s.pid, 402);
        assert_eq!(s.user_id, Some(501));
        assert_eq!(s.parent_pid, Some(401));
        assert_eq!(s.executable, "/usr/bin/git");
        assert_eq!(s.args, ["git", "status", "--short"]);
        assert_eq!(s.parent_executable.as_deref(), Some("/bin/zsh"));
        assert_eq!(
            s.working_directory.as_deref(),
            Some("/Users/example/dev/site")
        );
        assert_eq!(s.signing_id.as_deref(), Some("com.apple.git"));
        assert_eq!(s.team_id, None);
        assert_eq!(s.platform_binary, Some(true));
        assert_eq!(s.timestamp, "2026-10-04T00:00:02.000002Z");
    }
    // A list of another length is not a token: the format changed.
    let short = exec(7, "[501,501,20,501,20,402,100001]");
    let said = line(short.as_bytes()).unwrap_err();
    assert!(said.contains("event.exec.target.audit_token"), "{said}");
}

#[test]
fn who_each_process_of_a_start_is_read_from_either_shape_and_a_shape_nobody_expects_is_absent() {
    // A pid is reused; with its version and start time it names one process. The reader
    // takes the audit token of the process before the `exec`, of the program started and of
    // the parent in both shapes eslogger has written, and the script. A shape it does not
    // know leaves that part absent and the start read: only the started program's pid is
    // needed, and it is the one part whose absence fails a reading.
    let before =
        r#""audit_token":{"pid":402,"pidversion":9401},"start_time":"2026-10-04T00:00:01.900000Z""#;
    let s = start_of(&kept_exec(
        before,
        r#"{"pid":402,"euid":501,"pidversion":9402}"#,
        r#"{"pid":401,"pidversion":9300}"#,
        r#"{"path":"/Users/example/run.sh"}"#,
    ));
    let at = Some("2026-10-04T00:00:01.900000Z".to_string());
    assert_eq!(
        (s.pid, s.who.pid_version, s.who.started.clone(), s.user_id),
        (402, Some(9402), at.clone(), Some(501))
    );
    assert_eq!(
        s.who.instigator,
        Identity {
            pid: Some(402),
            pid_version: Some(9401),
            started: at.clone(),
            ..Identity::default()
        }
    );
    assert_eq!(
        s.who.parent,
        Identity {
            pid: Some(401),
            pid_version: Some(9300),
            started: None,
            ..Identity::default()
        }
    );
    assert_eq!(s.who.script.as_deref(), Some("/Users/example/run.sh"));
    assert_eq!(
        (s.who.codesigning_flags, s.who.instigator_codesigning_flags),
        (Some(570522304), Some(570522385))
    );
    assert_eq!(s.kept, ALL_KEPT);
    // The eight words of audit_token_t, for each of the three.
    let s = start_of(&kept_exec(
        r#""audit_token":[501,501,20,501,20,402,100001,9401],"start_time":null"#,
        "[501,501,20,501,20,402,100001,9402]",
        "[501,501,20,501,20,401,100001,9300]",
        "null",
    ));
    assert_eq!(
        (s.pid, s.who.pid_version, s.user_id),
        (402, Some(9402), Some(501))
    );
    assert_eq!(
        (
            s.who.instigator.pid,
            s.who.instigator.pid_version,
            s.who.instigator.started
        ),
        (Some(402), Some(9401), None)
    );
    assert_eq!(
        (s.who.parent.pid, s.who.parent.pid_version),
        (Some(401), Some(9300))
    );
    assert_eq!(s.who.script, None);
    assert_eq!(s.kept, ALL_KEPT);
    // Shapes nobody expects: absent, and the start read whole.
    let s = start_of(&kept_exec(
        r#""audit_token":"402","start_time":{"tv_sec":1}"#,
        r#"{"pid":402,"euid":501,"pidversion":"9402"}"#,
        "[401,9300]",
        r#"{"path":["/Users/example/run.sh"]}"#,
    ));
    assert_eq!((s.pid, s.who.pid_version), (402, None));
    assert_eq!(s.who.instigator, Identity::default());
    assert_eq!(s.who.parent, Identity::default());
    assert_eq!(s.who.script, None);
    assert_eq!(s.args, ["sh", "run.sh"]);
    // A line of the collector before it kept them: as it was always read, keeping none.
    let s = start_of(&exec(7, OBJECT));
    assert_eq!(
        (
            s.who.pid_version,
            s.who.started.clone(),
            s.who.script.clone(),
            s.kept
        ),
        (None, None, None, 0)
    );
    assert_eq!(
        (s.who.instigator, s.who.parent, s.who.codesigning_flags),
        (Identity::default(), Identity::default(), None)
    );
    // What each mark stands for: a line that kept only some says so.
    let no_script = kept_exec(before, OBJECT, "null", "null").replace(r#""script":null,"#, "");
    assert_eq!(start_of(&no_script).kept, IDENTITY | SIGNATURE);
    let no_flags =
        kept_exec(before, OBJECT, "null", "null").replace(r#","codesigning_flags":570522304"#, "");
    assert_eq!(start_of(&no_flags).kept, IDENTITY | SCRIPT);
    let no_start = kept_exec(before, OBJECT, "null", "null").replace(
        r#""start_time":"2026-10-04T00:00:01.900000Z","parent"#,
        r#""parent"#,
    );
    assert_eq!(start_of(&no_start).kept, SCRIPT | SIGNATURE);
}

#[test]
fn the_users_groups_responsible_process_and_process_group_are_read_as_given_and_a_wrong_shape_is_absent()
 {
    // The responder puts matches together by the process they belong to. The reader
    // takes the real user and the groups of the program started and of the process before
    // the `exec`, from either shape of audit token, the responsible process and the process
    // group. A value of another shape is absent, never guessed, and the start is read.
    let with = |before: &str, target: &str, responsible: &str, group: &str| {
        kept_exec(before, target, "null", "null").replace(
            r#""ppid":401"#,
            &format!(r#""responsible_audit_token":{responsible},"group_id":{group},"ppid":401"#),
        )
    };
    let users = |real_user_id, group_id, real_group_id| Users {
        real_user_id,
        group_id,
        real_group_id,
    };
    let told = |s: &ProcessStart| {
        (
            s.user_id,
            s.who.users.clone(),
            s.who.instigator.user_id,
            s.who.instigator.users.clone(),
            (s.who.responsible.pid, s.who.responsible.pid_version),
            s.who.process_group,
        )
    };
    let given = (
        Some(501),
        users(Some(502), Some(20), Some(21)),
        Some(503),
        users(Some(504), Some(22), Some(23)),
        (Some(300), Some(9200)),
        Some(400),
    );
    let object = with(
        r#""audit_token":{"pid":402,"pidversion":9401,"euid":503,"egid":22,"ruid":504,"rgid":23}"#,
        r#"{"pid":402,"pidversion":9402,"euid":501,"egid":20,"ruid":502,"rgid":21}"#,
        r#"{"pid":300,"pidversion":9200}"#,
        "400",
    );
    assert_eq!(told(&start_of(&object)), given);
    // The eight words of audit_token_t: auid, euid, egid, ruid, rgid, pid, asid, pidversion.
    let words = with(
        r#""audit_token":[0,503,22,504,23,402,100001,9401]"#,
        "[0,501,20,502,21,402,100001,9402]",
        "[0,501,20,501,20,300,100001,9200]",
        "400",
    );
    assert_eq!(told(&start_of(&words)), given);
    // Shapes nobody expects: each such value absent, the rest kept, the start read.
    let odd = with(
        r#""audit_token":[0,503,22,504,23,402,100001]"#,
        r#"{"pid":402,"pidversion":9402,"euid":501,"egid":"20","ruid":502.5,"rgid":[21]}"#,
        r#""300""#,
        r#""400""#,
    );
    let s = start_of(&odd);
    assert_eq!(
        told(&s),
        (
            Some(501),
            Users::default(),
            None,
            Users::default(),
            (None, None),
            None
        )
    );
    assert_eq!(s.args, ["sh", "run.sh"]);
    let one_word = with(
        r#""audit_token":null"#,
        r#"[0,501,"20",502,21,402,100001,9402]"#,
        "null",
        "null",
    );
    assert_eq!(
        start_of(&one_word).who.users,
        users(Some(502), None, Some(21))
    );
    // A line of the collector before it kept them: none of them, and nothing fails.
    let s = start_of(&exec(7, OBJECT));
    assert_eq!(
        told(&s),
        (
            Some(501),
            Users::default(),
            None,
            Users::default(),
            (None, None),
            None
        )
    );
}

#[test]
fn who_did_a_file_event_is_read_where_its_line_gives_it_and_an_older_line_keeps_none() {
    // As for a start: the program that created or renamed a file, by its audit token in
    // either shape and its start time, and its signing id, which a rule of Elastic's reads.
    let kept = |token: &str, started: &str, signing: &str| {
        created(3, "/Users/example/a").replace(
                r#"{"executable":{"path":"/usr/bin/curl"}}"#,
                &format!(
                    r#"{{"executable":{{"path":"/usr/bin/curl"}},"audit_token":{token},"start_time":{started},"signing_id":{signing}}}"#
                ),
            )
    };
    let file_of = |text: &str| match line(text.as_bytes()) {
        Ok(Line::File { event: Some(f), .. }) => *f,
        other => panic!("{other:?}: {text}"),
    };
    let f = file_of(&kept(
        r#"{"pid":500,"pidversion":9500}"#,
        r#""2026-10-04T00:00:02.5Z""#,
        r#""com.apple.curl""#,
    ));
    assert_eq!(
        f.instigator,
        Identity {
            pid: Some(500),
            pid_version: Some(9500),
            started: Some("2026-10-04T00:00:02.5Z".into()),
            ..Identity::default()
        }
    );
    assert_eq!(
        (f.signing_id.as_deref(), f.kept),
        (Some("com.apple.curl"), IDENTITY | SIGNATURE)
    );
    let f = file_of(&kept("[501,501,20,501,20,500,100001,9500]", "null", "null"));
    assert_eq!(
        (
            f.instigator.pid,
            f.instigator.pid_version,
            f.signing_id,
            f.kept
        ),
        (Some(500), Some(9500), None, IDENTITY | SIGNATURE)
    );
    let f = file_of(&kept(
        r#""500""#,
        r#"{"tv_sec":1}"#,
        r#"["com.apple.curl"]"#,
    ));
    assert_eq!((f.instigator, f.signing_id), (Identity::default(), None));
    assert_eq!(f.path, "/Users/example/a");
    let f = file_of(&created(3, "/Users/example/a"));
    assert_eq!(
        (f.instigator, f.signing_id, f.kept),
        (Identity::default(), None, 0)
    );
    // What each mark stands for: a line that kept only one says so.
    let only_who = kept("null", "null", "null").replace(r#","signing_id":null"#, "");
    assert_eq!(file_of(&only_who).kept, IDENTITY);
    let only_signer = kept("null", "null", "null").replace(r#","start_time":null"#, "");
    assert_eq!(file_of(&only_signer).kept, SIGNATURE);
}

#[test]
fn the_signer_of_the_process_that_acted_is_read_as_given_and_a_wrong_shape_is_absent() {
    // The process before an `exec` and the process behind a file event: its signing id,
    // team id, platform flag and code-signing flags, as the line gives them. A value of
    // another shape is absent and the line is read, a line without them reads as before,
    // and what marks the signature kept is the same keys as before.
    let signer = |signing: &str, team: &str, platform: &str, flags: &str| {
        format!(
            r#""signing_id":{signing},"team_id":{team},"is_platform_binary":{platform},"codesigning_flags":{flags}"#
        )
    };
    let given = signer(
        r#""com.example.tool""#,
        r#""EXAMPLE123""#,
        "false",
        "570522385",
    );
    let odd = signer("7", "{}", r#""true""#, "2.5");
    let start = |signer: &str| {
        start_of(&exec(7, OBJECT).replace(
            r#""process":{"executable":{"path":"/bin/zsh"}}"#,
            &format!(r#""process":{{"executable":{{"path":"/bin/zsh"}},{signer}}}"#),
        ))
    };
    let told = |s: &ProcessStart| {
        (
            s.who.instigator_signing_id.clone(),
            s.who.instigator_team_id.clone(),
            s.who.instigator_platform_binary,
            s.who.instigator_codesigning_flags,
        )
    };
    let s = start(&given);
    assert_eq!(
        told(&s),
        (
            Some("com.example.tool".into()),
            Some("EXAMPLE123".into()),
            Some(false),
            Some(570522385)
        )
    );
    // The program started keeps its own signer: none of the instigator's reaches it. Nor do
    // the instigator's keys mark anything kept: the marks of a start are the target's.
    assert_eq!(
        (s.signing_id.clone(), s.team_id.clone(), s.platform_binary),
        (Some("com.apple.git".into()), None, Some(true))
    );
    assert_eq!(s.kept, 0);
    let s = start(&odd);
    assert_eq!(told(&s), (None, None, None, None));
    assert_eq!(s.args, ["git", "status", "--short"]);
    assert_eq!(told(&start_of(&exec(7, OBJECT))), (None, None, None, None));
    let file = |signer: &str| {
        file_of_line(&created(3, "/Users/example/a").replace(
            r#"{"executable":{"path":"/usr/bin/curl"}}"#,
            &format!(r#"{{"executable":{{"path":"/usr/bin/curl"}},{signer}}}"#),
        ))
    };
    let told = |f: &FileEvent| {
        (
            f.signing_id.clone(),
            f.team_id.clone(),
            f.platform_binary,
            f.codesigning_flags,
        )
    };
    let f = file(&given);
    assert_eq!(
        (told(&f), f.kept),
        (
            (
                Some("com.example.tool".into()),
                Some("EXAMPLE123".into()),
                Some(false),
                Some(570522385)
            ),
            SIGNATURE
        )
    );
    let f = file(&odd);
    assert_eq!((told(&f), f.kept), ((None, None, None, None), SIGNATURE));
    assert_eq!(f.path, "/Users/example/a");
    let f = file_of_line(&created(3, "/Users/example/a"));
    assert_eq!((told(&f), f.kept), ((None, None, None, None), 0));
}

#[test]
fn a_file_event_is_read_and_one_it_cannot_make_out_is_counted_never_a_failed_reading() {
    // The reading goes on serving program starts whatever shape a file event comes in: a
    // file event this reader cannot make out is counted as such, its number still counted
    // for losses, and never fails the reading or passes as nothing. A file created is
    // never told as renamed, whatever else its line holds.
    let stray = created(7, "/private/tmp/6202033").replace(
        r#""destination":"#,
        r#""source":"/private/tmp/y","destination":"#,
    );
    let Ok(Line::File {
        kind: 0,
        seq: Some(7),
        event: Some(f),
    }) = line(stray.as_bytes())
    else {
        panic!("a create");
    };
    assert_eq!(
        *f,
        FileEvent {
            timestamp: "2026-10-04T00:00:03.000003Z".into(),
            action: "create",
            path: "/private/tmp/6202033".into(),
            source: None,
            executable: "/usr/bin/curl".into(),
            ..FileEvent::default()
        }
    );
    let renamed = r#"{"schema_version":1,"seq_num":2,"time":"t","process":{"executable":{"path":"/bin/mv"}},"event":{"rename":{"destination":"/Library/LaunchDaemons/b.plist","source":"/private/tmp/a.plist"}}}"#;
    let Ok(Line::File {
        kind: 1,
        event: Some(f),
        ..
    }) = line(renamed.as_bytes())
    else {
        panic!("a rename");
    };
    assert_eq!(
        (f.action, f.path.as_str(), f.source.as_deref()),
        (
            "rename",
            "/Library/LaunchDaemons/b.plist",
            Some("/private/tmp/a.plist")
        )
    );
    for (why, text) in [
        (
            "the filter's line for a shape it did not know",
            r#"{"schema_version":1,"seq_num":9,"time":"t","event":{"create":{}}}"#.to_string(),
        ),
        ("a path that is not absolute", created(9, "tmp/x")),
        (
            "no program",
            created(9, "/x").replace(r#""process":{"executable":{"path":"/usr/bin/curl"}},"#, ""),
        ),
        (
            "no time",
            created(9, "/x").replace(r#""time":"2026-10-04T00:00:03.000003Z","#, ""),
        ),
        (
            "a rename without its source",
            renamed
                .replace(r#","source":"/private/tmp/a.plist""#, "")
                .replace("2,", "9,"),
        ),
    ] {
        assert_eq!(
            line(text.as_bytes()),
            Ok(Line::File {
                kind: FILE_KINDS
                    .iter()
                    .position(|k| text.contains(&format!("\"{k}\"")))
                    .unwrap(),
                seq: Some(9),
                event: None
            }),
            "{why}"
        );
    }
    // Without its number its losses cannot be counted: it is not made out either.
    let bare = created(1, "/x").replace(r#""seq_num":1,"#, "");
    assert_eq!(
        line(bare.as_bytes()),
        Ok(Line::File {
            kind: 0,
            seq: None,
            event: None
        })
    );
    // An unknown schema_version fails the reading whatever the event.
    let two = created(1, "/x").replace(r#""schema_version":1"#, r#""schema_version":2"#);
    assert!(line(two.as_bytes()).is_err());
}

#[test]
fn an_unknown_schema_version_fails_the_reading_with_its_reason() {
    // Apple says new events may come without a new schema_version; a new one means the
    // format changed in a way this reader cannot vouch for.
    let two = exec(1, OBJECT).replace(r#""schema_version":1"#, r#""schema_version":2"#);
    let said = line(two.as_bytes()).unwrap_err();
    assert!(said.contains("schema_version 2"), "{said}");
}

#[test]
fn a_missing_field_is_a_change_of_format_never_a_default_and_a_new_version_alone_is_not() {
    // A field read as missing would count starts with nothing in them as seen.
    for (field, without) in [
        ("seq_num", exec(1, OBJECT).replace(r#""seq_num":1,"#, "")),
        (
            "event.exec.args",
            exec(1, OBJECT).replace(r#"["git","status","--short"]"#, "null"),
        ),
        (
            "time",
            exec(1, OBJECT).replace(r#""time":"2026-10-04T00:00:02.000002Z","#, ""),
        ),
        (
            "event.exec.target.executable.path",
            exec(1, OBJECT).replace(r#"{"path":"/usr/bin/git"}"#, r#"{"path":null}"#),
        ),
        (
            "schema_version",
            exec(1, OBJECT).replace(r#""schema_version":1,"#, ""),
        ),
        (
            "an event",
            r#"{"schema_version":1,"seq_num":3}"#.to_string(),
        ),
    ] {
        let said = line(without.as_bytes()).unwrap_err();
        assert!(said.contains(field), "{field}: {said}");
    }
    // macOS raises the message version as it adds fields; what is read is still there.
    let eleven = exec(1, OBJECT).replace(r#""version":10"#, r#""version":11"#);
    assert!(matches!(
        line(eleven.as_bytes()),
        Ok(Line::Exec {
            version: Some(11),
            ..
        })
    ));
    // Half a line, split between two files, is counted and skipped; so is any JSON that is
    // not a message. A message of another kind is ignored.
    assert_eq!(line(b"{\"schema_version\":1,"), Ok(Line::Unreadable));
    assert_eq!(line(b"[1,2]"), Ok(Line::Unreadable));
    let close = r#"{"schema_version":1,"version":10,"seq_num":1,"event":{"close":{}}}"#;
    assert_eq!(line(close.as_bytes()), Ok(Line::Other));
}

#[test]
fn line_reader_matches_json_semantics_for_duplicates_wrong_types_nulls_and_tokens() {
    // Non-objects, trailing garbage, and malformed syntax inside skipped/wrong-type values.
    for bad in [
        b"".as_slice(),
        b"123",
        b"[1,2]",
        b"\"text\"",
        b"true",
        b"null",
        b"{} trailing",
        b"{\"schema_version\":1,\"event\":{\"exec\":{\"target\":{\"signing_id\":[1,}}}}",
        b"{\"schema_version\":1,\"event\":{\"exec\":{\"target\":{\"signing_id\":{\"a\":}}}}}",
    ] {
        assert_eq!(
            line(bad),
            Ok(Line::Unreadable),
            "{:?}",
            std::str::from_utf8(bad)
        );
    }

    // Marker requires exact boolean true and absent `event` key (`"event": null` is present).
    assert_eq!(line(br#"{"unreadable":true}"#), Ok(Line::Marker));
    for non_marker in [
        br#"{"unreadable":true,"event":null}"#.as_slice(),
        br#"{"unreadable":"true"}"#,
        br#"{"unreadable":1}"#,
        br#"{"unreadable":true,"unreadable":false}"#,
    ] {
        let err = line(non_marker).unwrap_err();
        assert!(err.contains("schema_version"), "{err}");
    }
    assert!(
        line(br#"{"schema_version":1,"event":null}"#)
            .unwrap_err()
            .contains("an event")
    );

    // `"create": null` / `"rename": null` are still file lines with `event: None`;
    // `"exec": null` and `"exec": {}` lack `event.exec.target`, while `"target": null`
    // passes the target check and lacks `event.exec.target.audit_token`.
    assert_eq!(
        line(br#"{"schema_version":1,"seq_num":4,"event":{"create":null}}"#),
        Ok(Line::File {
            kind: 0,
            seq: Some(4),
            event: None,
        })
    );
    assert_eq!(
        line(br#"{"schema_version":1,"seq_num":5,"event":{"rename":null}}"#),
        Ok(Line::File {
            kind: 1,
            seq: Some(5),
            event: None,
        })
    );
    assert!(
        line(br#"{"schema_version":1,"seq_num":1,"event":{"exec":null}}"#)
            .unwrap_err()
            .contains("event.exec.target")
    );
    assert!(
        line(br#"{"schema_version":1,"seq_num":1,"event":{"exec":{}}}"#)
            .unwrap_err()
            .contains("event.exec.target")
    );
    assert!(
        line(br#"{"schema_version":1,"seq_num":1,"event":{"exec":{"target":null}}}"#)
            .unwrap_err()
            .contains("event.exec.target.audit_token")
    );

    // Duplicate keys (last-wins), escaped keys, `null` MARKS keys, and wrong-typed optional
    // fields parse cleanly without turning into `Line::Unreadable`.
    let dup_and_wrong = br#"{
            "a\"b": 1,
            "\u0073chema_version": 2,
            "schema_version": 1,
            "seq_num": 1,
            "seq_num": 9,
            "version": -1,
            "time": "2026-10-04T00:00:02Z",
            "process": 42,
            "event": {
                "exec": {
                    "args": [1],
                    "args": ["tool", "-v"],
                    "cwd": 7,
                    "script": null,
                    "target": {
                        "executable": {"ignored": 1, "path": "/old", "path": "/usr/bin/tool"},
                        "audit_token": {"\u0070id": 1, "pid": 77, "euid": 501, "ruid": 502, "egid": 20, "rgid": 21, "pidversion": 3, "extra": true},
                        "parent_audit_token": "bad",
                        "responsible_audit_token": [1, 2, 3, 4, 5, 6, 7],
                        "ppid": -5,
                        "group_id": 1.5,
                        "signing_id": [1, 2],
                        "team_id": {"k": 1},
                        "is_platform_binary": "yes",
                        "start_time": null,
                        "codesigning_flags": 9223372036854775808
                    }
                }
            }
        }"#;
    let Ok(Line::Exec {
        seq,
        version,
        start,
    }) = line(dup_and_wrong)
    else {
        panic!("expected Line::Exec");
    };
    assert_eq!(seq, 9);
    assert_eq!(version, None);
    assert_eq!(start.executable, "/usr/bin/tool");
    assert_eq!(start.args, vec!["tool", "-v"]);
    assert_eq!(start.pid, 77);
    assert_eq!(start.parent_pid, Some(-5));
    assert_eq!(start.user_id, Some(501));
    assert_eq!(start.who.pid_version, Some(3));
    assert_eq!(start.who.users.real_user_id, Some(502));
    assert_eq!(start.who.users.group_id, Some(20));
    assert_eq!(start.who.users.real_group_id, Some(21));
    assert_eq!(start.who.process_group, None);
    assert_eq!(start.signing_id, None);
    assert_eq!(start.team_id, None);
    assert_eq!(start.platform_binary, None);
    assert_eq!(start.working_directory, None);
    assert_eq!(start.who.codesigning_flags, None);
    assert_eq!(start.who.started, None);
    assert_eq!(start.who.script, None);
    assert_eq!(start.who.parent, Identity::default());
    assert_eq!(start.who.responsible, Identity::default());
    assert_eq!(start.kept, IDENTITY | SCRIPT | SIGNATURE);

    // 8-word array `audit_token` shape vs wrong lengths (7 and 9 words).
    let arr_token = br#"{
            "schema_version": 1,
            "seq_num": 2,
            "time": "2026-10-04T00:00:02Z",
            "event": {
                "exec": {
                    "args": ["tool"],
                    "target": {
                        "executable": {"path": "/usr/bin/tool"},
                        "audit_token": [0, 501, 20, 502, 21, 99, 100, 7],
                        "parent_audit_token": [0, 0, 0, 0, 0, 10, 0, 2],
                        "responsible_audit_token": [0, 0, 0, 0, 0, 11, 0, 3, 999]
                    }
                }
            }
        }"#;
    let Ok(Line::Exec { start, .. }) = line(arr_token) else {
        panic!("expected Line::Exec for 8-word audit_token");
    };
    assert_eq!(start.pid, 99);
    assert_eq!(start.user_id, Some(501));
    assert_eq!(start.who.pid_version, Some(7));
    assert_eq!(start.who.users.real_user_id, Some(502));
    assert_eq!(start.who.users.group_id, Some(20));
    assert_eq!(start.who.users.real_group_id, Some(21));
    assert_eq!(start.who.parent.pid, Some(10));
    assert_eq!(start.who.parent.pid_version, Some(2));
    assert_eq!(start.who.responsible, Identity::default());
    assert_eq!(start.kept, 0);

    // Wrong-typed required fields return the exact missing-field errors, never Unreadable.
    for (expected, raw) in [
        (
            "seq_num",
            r#"{"schema_version":1,"seq_num":-1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
        ),
        (
            "seq_num",
            r#"{"schema_version":1,"seq_num":"1","time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
        ),
        (
            "time",
            r#"{"schema_version":1,"seq_num":1,"time":42,"event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
        ),
        (
            "event.exec.target.executable.path",
            r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":7,"audit_token":{"pid":1}}}}}"#,
        ),
        (
            "event.exec.args",
            r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":["ok",2],"target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
        ),
        (
            "event.exec.args",
            r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":"nope","target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
        ),
        (
            "event.exec.target.audit_token",
            r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":[0,1,2,3,4,5,6]}}}}"#,
        ),
        (
            "event.exec.target.audit_token",
            r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":[0,1,2,3,4,"bad",6,7]}}}}"#,
        ),
    ] {
        let err = line(raw.as_bytes()).unwrap_err();
        assert!(err.contains(expected), "{expected}: {err}");
    }

    // File event duplicate keys and `null` MARKS keys (`start_time`, `signing_id`).
    let file_dup = br#"{
            "schema_version": 1,
            "seq_num": 3,
            "time": "2026-10-04T00:00:02Z",
            "process": {
                "executable": {"path": "/usr/bin/touch"},
                "start_time": null,
                "signing_id": "first",
                "signing_id": null
            },
            "event": {
                "create": {"ignored": 1, "destination": "/tmp/a", "destination": "/tmp/b"}
            }
        }"#;
    let Ok(Line::File {
        kind: 0,
        seq: Some(3),
        event: Some(ev),
    }) = line(file_dup)
    else {
        panic!("expected Line::File");
    };
    assert_eq!(ev.path, "/tmp/b");
    assert_eq!(ev.signing_id, None);
    assert_eq!(ev.instigator.started, None);
    assert_eq!(ev.kept, IDENTITY | SIGNATURE);

    // Duplicate `create` overwritten by `null` yields `event: None`.
    assert_eq!(
            line(br#"{"schema_version":1,"seq_num":3,"time":"2026-10-04T00:00:02Z","process":{"executable":{"path":"/usr/bin/touch"}},"event":{"create":{"destination":"/tmp/a"},"create":null}}"#),
            Ok(Line::File {
                kind: 0,
                seq: Some(3),
                event: None,
            })
        );

    // Ignored fields and wrong-typed containers still reject lone UTF-16 surrogates and
    // out-of-range floats as `Line::Unreadable`.
    for unreadable in [
        &br#"{"schema_version":1,"event":{"fork":{"note":"\uD800"}}}"#[..],
        br#"{"unreadable":true,"extra":1e309}"#,
        br#"{"schema_version":1,"seq_num":[1e309],"event":{"exec":{}}}"#,
    ] {
        assert_eq!(line(unreadable), Ok(Line::Unreadable));
    }
}

#[test]
fn line_at_run_returns_the_collector_run_only_when_the_file_name_carries_one() {
    let at = |file: &str| LineAt {
        file: file.to_string(),
        row: 1,
        offset: 0,
    };
    assert_eq!(
        at("exec-20261004T000013-20261004T000000.jsonl").run(),
        Some(20261004000013)
    );
    // Rotated file in the same run gives the same run number.
    assert_eq!(
        at("exec-20261004T000013-20261004T010000.jsonl").run(),
        Some(20261004000013)
    );
    // A later run gives a different run number.
    assert_eq!(
        at("exec-20261004T010000-20261004T010000.jsonl").run(),
        Some(20261004010000)
    );
    // Earlier collector files name only the hour (run == 0): no run is known.
    assert_eq!(at("exec-20261004T00.jsonl").run(), None);
    // Non-collector names carry no run.
    assert_eq!(at("other.jsonl").run(), None);
}

#[test]
fn rare_file_event_kinds_are_read_counted_and_unreadable_shapes_are_counted_never_dropped() {
    let dir = crate::common::Scratch::new("rare-kinds-reader");
    let root = dir.join("root");
    let plist = root.join(PLIST);
    let collects_path = root.join(COLLECTS);
    let log_dir = root.join(LOG);
    std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
    std::fs::create_dir_all(collects_path.parent().unwrap()).unwrap();
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::write(&plist, b"<plist/>").unwrap();
    std::fs::write(
        plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        b"<plist/>",
    )
    .unwrap();
    std::fs::write(
            &collects_path,
            br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override"]"#,
        )
        .unwrap();

    // Direct line parsing: valid deleteextattr and gatekeeper_user_override.
    let del_ok = br#"{"schema_version":1,"seq_num":10,"time":"2026-10-04T00:00:01Z","process":{"executable":{"path":"/usr/bin/xattr"},"audit_token":{"pid":501,"pidversion":2,"euid":501},"start_time":"2026-10-04T00:00:00Z","signing_id":"com.apple.xattr","team_id":null,"is_platform_binary":true,"codesigning_flags":570522385},"event":{"deleteextattr":{"target":"/Users/example/Downloads/tool.dmg","extattr":"com.apple.quarantine"}}}"#;
    let Ok(Line::File {
        kind: 2,
        seq: Some(10),
        event: Some(ev),
    }) = line(del_ok)
    else {
        panic!("expected valid deleteextattr");
    };
    assert_eq!(ev.action, "deleteextattr");
    assert_eq!(ev.path, "/Users/example/Downloads/tool.dmg");
    assert_eq!(ev.source, None);
    assert_eq!(ev.attribute.as_deref(), Some("com.apple.quarantine"));
    assert_eq!(ev.executable, "/usr/bin/xattr");
    assert_eq!(ev.signing_id.as_deref(), Some("com.apple.xattr"));

    let gk_ok = br#"{"schema_version":1,"seq_num":40,"time":"2026-10-04T00:00:02Z","process":{"executable":{"path":"/usr/sbin/spctl"},"audit_token":{"pid":502,"pidversion":3,"euid":0},"start_time":"2026-10-04T00:00:00Z","signing_id":"com.apple.spctl"},"event":{"gatekeeper_user_override":{"file":"/Applications/Invented.app","sha256":"deadbeef"}}}"#;
    let Ok(Line::File {
        kind: 3,
        seq: Some(40),
        event: Some(ev),
    }) = line(gk_ok)
    else {
        panic!("expected valid gatekeeper_user_override");
    };
    assert_eq!(ev.action, "gatekeeper_user_override");
    assert_eq!(ev.path, "/Applications/Invented.app");
    assert_eq!(ev.source, None);
    assert_eq!(ev.attribute, None);
    assert_eq!(ev.executable, "/usr/sbin/spctl");

    // Unreadable shapes of both kinds are counted as unreadable file events (`event: None`),
    // never dropped and never a failed reading.
    for (expected_kind, bad) in [
            (
                2usize,
                &br#"{"schema_version":1,"seq_num":11,"time":"2026-10-04T00:00:03Z","event":{"deleteextattr":{}}}"#[..],
            ),
            (
                2,
                br#"{"schema_version":1,"seq_num":12,"time":"2026-10-04T00:00:03Z","process":{"executable":{"path":"/usr/bin/xattr"}},"event":{"deleteextattr":{"target":"/Users/example/a","extattr":""}}}"#,
            ),
            (
                2,
                br#"{"schema_version":1,"seq_num":13,"time":"2026-10-04T00:00:03Z","process":{"executable":{"path":"/usr/bin/xattr"}},"event":{"deleteextattr":{"target":"relative/path","extattr":"com.apple.quarantine"}}}"#,
            ),
            (
                3,
                br#"{"schema_version":1,"seq_num":41,"time":"2026-10-04T00:00:03Z","event":{"gatekeeper_user_override":{}}}"#,
            ),
            (
                3,
                br#"{"schema_version":1,"seq_num":42,"time":"2026-10-04T00:00:03Z","process":{"executable":{"path":"/usr/sbin/spctl"}},"event":{"gatekeeper_user_override":{"file":"relative/app"}}}"#,
            ),
        ] {
            assert_eq!(
                line(bad),
                Ok(Line::File {
                    kind: expected_kind,
                    seq: Some(match expected_kind {
                        2 => match bad {
                            b if b.windows(2).any(|w| w == b"11") => 11,
                            b if b.windows(2).any(|w| w == b"12") => 12,
                            _ => 13,
                        },
                        _ => match bad {
                            b if b.windows(2).any(|w| w == b"41") => 41,
                            _ => 42,
                        },
                    }),
                    event: None,
                })
            );
        }

    // End-to-end reader pass:
    // - First sighting of deleteextattr (seq 10) and gatekeeper_user_override (seq 40) is NOT a loss.
    // - A filter marker between seq 10 and seq 12 of deleteextattr is absorbed into the gap (0 lost, 1 unreadable).
    // - A gap from seq 12 to seq 15 of deleteextattr counts 2 lost.
    // - An unreadable gatekeeper_user_override at seq 41 counts 1 files_unreadable.
    // - A restart (seq 1 <= 41) on gatekeeper_user_override counts 1 files_unknown_gaps.
    let del_12 = br#"{"schema_version":1,"seq_num":12,"time":"2026-10-04T00:00:04Z","process":{"executable":{"path":"/usr/bin/xattr"}},"event":{"deleteextattr":{"target":"/Users/example/b","extattr":"com.apple.quarantine"}}}"#;
    let del_15 = br#"{"schema_version":1,"seq_num":15,"time":"2026-10-04T00:00:05Z","process":{"executable":{"path":"/usr/bin/xattr"}},"event":{"deleteextattr":{"target":"/Users/example/c","extattr":"com.apple.quarantine"}}}"#;
    let gk_unreadable = br#"{"schema_version":1,"seq_num":41,"time":"2026-10-04T00:00:06Z","event":{"gatekeeper_user_override":{}}}"#;
    let gk_restart = br#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:07Z","process":{"executable":{"path":"/usr/sbin/spctl"}},"event":{"gatekeeper_user_override":{"file":"/Applications/Other.app"}}}"#;
    let exec_1 = br#"{"schema_version":1,"version":8,"seq_num":1,"time":"2026-10-04T00:00:01Z","process":{"executable":{"path":"/bin/sh"}},"event":{"exec":{"target":{"executable":{"path":"/usr/bin/true"},"audit_token":{"pid":500,"euid":501}},"args":["true"]}}}"#;
    let marker = br#"{"unreadable":true}"#;
    let mut content = Vec::new();
    for l in [
        exec_1.as_slice(),
        del_ok,
        marker,
        del_12,
        del_15,
        gk_ok,
        gk_unreadable,
        gk_restart,
    ] {
        content.extend_from_slice(l);
        content.push(b'\n');
    }
    std::fs::write(
        log_dir.join("exec-20261004T000000-20261004T000000.jsonl"),
        &content,
    )
    .unwrap();

    let now = crate::figures::now_secs();
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read(
        &tx,
        "run-1",
        "machine:mac",
        &root,
        now,
        tidy_job(&root),
        None,
    )
    .unwrap();
    tx.commit().unwrap();

    let lvl = level(&conn, now).unwrap().unwrap();
    assert_eq!(lvl.state, RUNNING);
    assert_eq!(lvl.files.since_check.files, 5);
    assert_eq!(lvl.files.since_check.lost, 2);
    assert_eq!(lvl.files.since_check.unknown_gaps, 1);
    assert_eq!(lvl.files.since_check.unreadable, 1);
    assert_eq!(lvl.since_check.unreadable, 1);
    assert_eq!(
        lvl.files.collected_mask(),
        FILE_CREATE | FILE_RENAME | FILE_DELETEEXTATTR | FILE_GATEKEEPER_OVERRIDE
    );

    let stored_seqs: Vec<(String, Option<i64>)> = conn
        .prepare("SELECT kind, last_seq FROM event_files ORDER BY kind")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        stored_seqs,
        vec![
            ("btm_launch_item_add".into(), None),
            ("connection".into(), None),
            ("create".into(), None),
            ("deleteextattr".into(), Some(15)),
            ("fork".into(), None),
            ("gatekeeper_user_override".into(), Some(1)),
            ("openssh_login".into(), None),
            ("rename".into(), None),
        ]
    );
    assert_eq!(file_log(&root).unwrap().len(), 1);
    assert!(basis(&conn).unwrap().contains("files:15"));

    // `message()` and `cannot_see()` reflect recorded and unrecorded kinds accurately.
    let mut with_arriving = lvl;
    with_arriving.arrivals = Arrivals::from([Arrival::Kept(Some(now)); 5]);
    // The kinds this record does not name are told as not collected, then taken as collected.
    let missing = message(&with_arriving)
        .file_events
        .unwrap()
        .kinds_not_collected;
    let missing: Vec<&str> = missing.iter().map(|m| m.kind.as_str()).collect();
    assert_eq!(missing, ["btm_launch_item_add", "openssh_login"]);
    for (k, not_seen) in [(4, LAUNCH_ITEMS_NOT_SEEN), (5, SSH_SIGN_INS_NOT_SEEN)] {
        assert!(cannot_see(&with_arriving).contains(&not_seen));
        with_arriving.files.kinds[k].collected = true;
        assert!(!cannot_see(&with_arriving).contains(&not_seen));
    }
    assert!(cannot_see(&with_arriving).contains(&FORKS_NOT_SEEN));
    with_arriving.forks.collected = true;
    assert!(!cannot_see(&with_arriving).contains(&FORKS_NOT_SEEN));
    let full_msg = message(&with_arriving);
    assert!(!full_msg.arriving.is_empty());
    let fe = full_msg.file_events.as_ref().unwrap();
    assert_eq!(
        fe.kinds,
        vec![
            "create",
            "rename",
            "deleteextattr",
            "gatekeeper_user_override",
            "btm_launch_item_add",
            "openssh_login"
        ]
    );
    assert!(fe.kinds_not_collected.is_empty());
    assert!(!full_msg.cannot_see.iter().any(|s| s == EXTATTR_NOT_SEEN));
    assert!(!full_msg.cannot_see.iter().any(|s| s == GATEKEEPER_NOT_SEEN));

    // Partial `collects` without `gatekeeper_user_override` and without both rare kinds.
    let mut partial = with_arriving;
    partial.files.kinds[3] = KindCollected {
        collected: false,
        why: Some(KIND_NOT_COLLECTED.to_string()),
    };
    let msg_no_gk = message(&partial);
    let fe = msg_no_gk.file_events.as_ref().unwrap();
    assert_eq!(
        fe.kinds,
        vec![
            "create",
            "rename",
            "deleteextattr",
            "btm_launch_item_add",
            "openssh_login"
        ]
    );
    assert_eq!(fe.kinds_not_collected.len(), 1);
    assert_eq!(fe.kinds_not_collected[0].kind, "gatekeeper_user_override");
    assert_eq!(fe.kinds_not_collected[0].reason, KIND_NOT_COLLECTED);
    assert!(!msg_no_gk.cannot_see.iter().any(|s| s == EXTATTR_NOT_SEEN));
    assert!(
        msg_no_gk
            .cannot_see
            .iter()
            .any(|s| s == GATEKEEPER_NOT_SEEN)
    );

    partial.files.kinds[2] = KindCollected {
        collected: false,
        why: Some(KIND_NOT_COLLECTED.to_string()),
    };
    let msg_earlier = message(&partial);
    assert!(msg_earlier.cannot_see.iter().any(|s| s == EXTATTR_NOT_SEEN));
    assert!(
        msg_earlier
            .cannot_see
            .iter()
            .any(|s| s == GATEKEEPER_NOT_SEEN)
    );

    // When `create` is collected and `rename` is not, `level()` reports `files.collected = false`
    // with `rename`'s reason, and `message()` exposes it in `not_collected_reason`.
    conn.execute(
        "UPDATE event_files SET collected = 0, why = ?1 WHERE kind = 'rename'",
        [STARTS_ONLY],
    )
    .unwrap();
    let half = level(&conn, now).unwrap().unwrap();
    assert!(!half.files.collected);
    assert_eq!(half.files.why.as_deref(), Some(STARTS_ONLY));
    let half_msg = message(&half);
    assert_eq!(
        half_msg
            .file_events
            .as_ref()
            .unwrap()
            .not_collected_reason
            .as_deref(),
        Some(STARTS_ONLY)
    );
}

#[test]
fn collects_reports_each_file_kind_from_every_state_of_the_record() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::common::Scratch::new("collects-per-kind");
    let root = dir.join("root");
    let plist = root.join(PLIST);
    let rec = root.join(COLLECTS);
    std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
    std::fs::create_dir_all(rec.parent().unwrap()).unwrap();
    std::fs::write(&plist, b"<plist/>").unwrap();
    std::fs::write(
        plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        b"<plist/>",
    )
    .unwrap();
    let daemon = std::fs::metadata(&plist).unwrap();

    let whys = |c: &FileCollects| -> [Option<&'static str>; 6] {
        std::array::from_fn(|k| c.0[k].as_ref().err().map(|e| e.why))
    };

    // 1. Missing `collects` file.
    let c = collects(&root, &daemon);
    assert_eq!(
        whys(&c),
        [
            Some(STARTS_ONLY),
            Some(STARTS_ONLY),
            Some(KIND_NOT_COLLECTED),
            Some(KIND_NOT_COLLECTED),
            Some(KIND_NOT_COLLECTED),
            Some(KIND_NOT_COLLECTED)
        ]
    );
    assert!(c.create_rename().is_err());

    // 2. Earlier collector (`exec create rename`): create/rename Ok, rare kinds KIND_NOT_COLLECTED.
    std::fs::write(&rec, br#"["/usr/bin/eslogger","exec","create","rename"]"#).unwrap();
    let c = collects(&root, &daemon);
    assert_eq!(
        whys(&c),
        [
            None,
            None,
            Some(KIND_NOT_COLLECTED),
            Some(KIND_NOT_COLLECTED),
            Some(KIND_NOT_COLLECTED),
            Some(KIND_NOT_COLLECTED)
        ]
    );
    assert!(c.create_rename().is_ok());

    // 3. macOS without gatekeeper_user_override: first three Ok, override KIND_NOT_COLLECTED.
    std::fs::write(
        &rec,
        br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr"]"#,
    )
    .unwrap();
    let c = collects(&root, &daemon);
    assert_eq!(
        whys(&c),
        [
            None,
            None,
            None,
            Some(KIND_NOT_COLLECTED),
            Some(KIND_NOT_COLLECTED),
            Some(KIND_NOT_COLLECTED)
        ]
    );
    assert!(c.create_rename().is_ok());

    assert_eq!(c.1.as_ref().unwrap_err().why, KIND_NOT_COLLECTED);

    // 4. Full collector with exact same mtime as launch daemon: every kind Ok.
    std::fs::write(
            &rec,
            br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override","btm_launch_item_add","openssh_login","fork"]"#,
        )
        .unwrap();
    std::fs::File::options()
        .append(true)
        .open(&rec)
        .unwrap()
        .set_modified(daemon.modified().unwrap())
        .unwrap();
    let c = collects(&root, &daemon);
    assert_eq!(whys(&c), [None; 6]);
    assert!(c.1.is_ok());

    // 5. Record older than launch daemon: REPLACED for every kind.
    let older = daemon.modified().unwrap() - std::time::Duration::from_secs(2);
    std::fs::File::options()
        .append(true)
        .open(&rec)
        .unwrap()
        .set_modified(older)
        .unwrap();
    let c = collects(&root, &daemon);
    assert_eq!(whys(&c), [Some(REPLACED); 6]);

    // 6. Invalid JSON: NOT_A_LIST for every kind.
    std::fs::write(&rec, b"not json").unwrap();
    let c = collects(&root, &daemon);
    assert_eq!(whys(&c), [Some(NOT_A_LIST); 6]);

    // 7. Unreadable record (mode 000): UNREAD_RECORD with errno for every kind.
    std::fs::set_permissions(&rec, std::fs::Permissions::from_mode(0o000)).unwrap();
    let c = collects(&root, &daemon);
    std::fs::set_permissions(&rec, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(whys(&c), [Some(UNREAD_RECORD); 6]);
    assert!(c.0.iter().all(|r| r.as_ref().unwrap_err().errno.is_some()));

    // 8. Unreachable parent directory (metadata fails with EACCES, not ENOENT): UNREAD_RECORD.
    let parent = rec.parent().unwrap();
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o000)).unwrap();
    let c = collects(&root, &daemon);
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(whys(&c), [Some(UNREAD_RECORD); 6]);
    assert!(c.0.iter().all(|r| r.as_ref().unwrap_err().errno.is_some()));
}

#[test]
fn gatekeeper_override_line_raises_a_high_finding_in_the_store() {
    let dir = crate::common::Scratch::new("gk-finding");
    let root = dir.join("root");
    let log_dir = root.join(LOG);
    let plist = root.join(PLIST);
    let rec = root.join(COLLECTS);
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
    std::fs::create_dir_all(rec.parent().unwrap()).unwrap();
    std::fs::write(&plist, b"<plist/>").unwrap();
    std::fs::write(
        plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        b"<plist/>",
    )
    .unwrap();
    std::fs::write(
            &rec,
            br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override"]"#,
        )
        .unwrap();
    let gk_line = br#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","process":{"executable":{"path":"/usr/sbin/spctl"}},"event":{"gatekeeper_user_override":{"file":"/Applications/Example.app/Contents/MacOS/Example"}}}"#;
    let mut content = Vec::from(gk_line.as_slice());
    content.push(b'\n');
    std::fs::write(
        log_dir.join("exec-20261004T000000-20261004T000000.jsonl"),
        &content,
    )
    .unwrap();

    let now = crate::figures::now_secs();
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read(
        &tx,
        "run-1",
        "machine:mac",
        &root,
        now,
        tidy_job(&root),
        None,
    )
    .unwrap();
    tx.commit().unwrap();

    let all = crate::findings::all(&conn, now).unwrap();
    let found: Vec<(String, Option<&'static str>)> = crate::status::needs_of(&all)
        .into_iter()
        .map(|i| (i.rule, i.severity))
        .collect();
    assert_eq!(
        found,
        vec![(
            "elastic:8154d01d-04d1-4695-bcbb-95a1bb606355".to_string(),
            Some("high")
        )]
    );
}

/// The five additions macOS gave, as the filter writes them: the rule's own samples.
const LAUNCH_ITEMS: [&str; 2] = [
    include_str!("../../../rules/immunity/launch_item_registered.silent.jsonl"),
    include_str!("../../../rules/immunity/launch_item_registered.fires.jsonl"),
];

#[test]
fn an_item_added_to_what_starts_by_itself_is_read_with_its_path_and_one_not_made_out_is_unreadable()
{
    let read = |l: &str| match line(l.as_bytes()) {
        Ok(Line::File { kind: 4, event, .. }) => event,
        other => panic!("{l}: {other:?}"),
    };
    let told: Vec<_> = (LAUNCH_ITEMS.iter().flat_map(|text| text.lines()))
        .map(|l| {
            let e = read(l).unwrap();
            let i = e.launch_item.unwrap();
            (e.path, i.item_type.unwrap(), i.legacy, i.program)
        })
        .collect();
    let row = |path: &str, item_type, legacy, program: Option<&str>| {
        (
            path.to_string(),
            item_type,
            legacy,
            program.map(str::to_string),
        )
    };
    let app = "/Applications/Example Helper.app";
    assert_eq!(
        told,
        [
            row(
                "/Users/example/Library/LaunchAgents/com.example.sample-agent.plist",
                3,
                true,
                Some("/usr/bin/true")
            ),
            row(
                "/Library/LaunchDaemons/com.example.sample-daemon.plist",
                4,
                true,
                Some("/usr/bin/true")
            ),
            row("/System/Applications/Calculator.app", 1, false, None),
            row(
                &format!("{app}/Contents/Library/LaunchAgents/com.example.helper-agent.plist"),
                3,
                false,
                Some(&format!("{app}/Contents/MacOS/example-true"))
            ),
            row(app, 1, false, None),
        ]
    );
    // A program given by its whole path is that path, though the app is given beside it.
    let agent = LAUNCH_ITEMS[1].lines().nth(1).unwrap();
    let whole = agent.replace(
        r#""executable_path":"Contents/MacOS/example-true""#,
        r#""executable_path":"/usr/local/bin/helper""#,
    );
    let item = read(&whole).unwrap().launch_item.unwrap();
    assert_eq!(item.program.as_deref(), Some("/usr/local/bin/helper"));
    // Without a path, or without the word the rule compares, it is counted and never quiet.
    for (part, other) in [
        (
            r#""app_url":"file:///Applications/Example%20Helper.app/""#,
            r#""app_url":null"#,
        ),
        (
            r#""item_url":"Contents/"#,
            r#""item_url":"https://example.com/"#,
        ),
        (
            r#""item_url":"Contents/"#,
            r#""item_url":"%2e%2e/Other.app/"#,
        ),
        (
            r#""executable_path":"Contents/"#,
            r#""executable_path":"../Other.app/"#,
        ),
        (r#""legacy":false"#, r#""legacy":null"#),
    ] {
        let changed = agent.replace(part, other);
        assert_ne!(changed, agent);
        assert_eq!(read(&changed), None, "{changed}");
    }
}

#[test]
fn an_item_set_to_start_by_itself_raises_a_finding_that_tells_it_and_a_list_in_a_launch_folder_none()
 {
    use crate::contract::v1::{self, LaunchItemType as T};
    let dir = crate::common::Scratch::new("launch-item-finding");
    let root = dir.join("root");
    let now = crate::figures::now_secs();
    crate::events::installed_lists(&root, now);
    std::fs::create_dir_all(root.join(LOG)).unwrap();
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let mut read_file = |name: &str, lines: &[&str]| {
        std::fs::write(root.join(LOG).join(name), lines.join("\n") + "\n").unwrap();
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        read(&tx, name, "machine:mac", &root, now, tidy_job(&root), None).unwrap();
        tx.commit().unwrap();
        crate::status::needs_of(&crate::findings::all(&conn, now).unwrap())
    };
    let silent: Vec<&str> = LAUNCH_ITEMS[0].lines().collect();
    let fires: Vec<&str> = LAUNCH_ITEMS[1].lines().collect();
    let first = "exec-20261222T100000-20261222T100000.jsonl";
    assert!(read_file(first, &silent).is_empty());
    let found = read_file("exec-20261222T110000-20261222T110000.jsonl", &fires);
    assert_eq!(found.len(), 3);
    assert!(found.iter().all(|f| f.rule.starts_with("immunity:")));
    assert!(found.iter().all(|f| f.severity == Some("high")));

    // Read back from the store, the evidence is what the lines gave.
    let whole: Vec<v1::Finding> = (found.iter())
        .map(|f| crate::finding_answer::one(&conn, &f.id, &[], false, now))
        .map(|f| f.unwrap().unwrap())
        .collect();
    let item = |f: &v1::Finding| -> (String, v1::LaunchItem) {
        let Some(v1::evidence::Body::PublishedRuleMatched(m)) =
            f.evidence.as_ref().and_then(|e| e.body.clone())
        else {
            panic!("{f:?}");
        };
        let [
            v1::Event {
                body: Some(v1::event::Body::FileEvent(e)),
            },
        ] = &m.events[..]
        else {
            panic!("{m:?}");
        };
        assert_eq!(e.action, v1::FileAction::BtmLaunchItemAdd as i32);
        assert_eq!(e.attribute_text, None);
        (e.path_text.clone(), e.launch_item.clone().unwrap())
    };
    let items: Vec<_> = whole.iter().map(item).collect();
    let (_, agent) = (items.iter())
        .find(|(_, i)| i.r#type == T::Agent as i32)
        .unwrap();
    let app = "/Applications/Example Helper.app";
    assert_eq!(
        *agent,
        v1::LaunchItem {
            r#type: T::Agent as i32,
            legacy: false,
            managed: Some(false),
            user_id: Some(501),
            program_text: Some(format!("{app}/Contents/MacOS/example-true")),
            item_url_text: "Contents/Library/LaunchAgents/com.example.helper-agent.plist".into(),
            app_url_text: Some("file:///Applications/Example%20Helper.app/".into()),
            instigator: Some(v1::Process {
                executable_text: "/usr/libexec/smd".into(),
                signing_id_text: Some("com.apple.xpc.smd".into()),
                ..Default::default()
            }),
            app: Some(v1::Process {
                executable_text: format!("{app}/Contents/MacOS/example-helper"),
                signing_id_text: Some("com.example.helper".into()),
                ..Default::default()
            }),
        }
    );
    // A person is told each item by its path and by the app that added it, or by who asked
    // where macOS names no app, and never the service of macOS that carried it.
    for (f, (path, item)) in whole.iter().zip(&items) {
        let text = crate::finding_text::finding(f, &crate::screen::Screen::pipe());
        assert!(text.contains(path), "{text}");
        let by = item.app.as_ref().or(item.instigator.as_ref()).unwrap();
        assert!(text.contains(&by.executable_text), "{text}");
        assert!(!text.contains("backgroundtaskmanagementd"), "{text}");
        assert!(!text.contains("/usr/libexec/smd"), "{text}");
    }
}

/// The sign-ins over SSH macOS gave, accepted and refused, as the filter writes them.
const SSH_SIGN_INS: [&str; 2] = [
    include_str!("../../../rules/immunity/ssh_sign_in_accepted.fires.jsonl"),
    include_str!("../../../rules/immunity/ssh_sign_in_refused.fires.jsonl"),
];

/// The sign-in the first sample of `SSH_SIGN_INS[of]` gives with `field` set to `to`.
fn sign_in(of: usize, field: &str, to: serde_json::Value) -> Option<Box<SshSignIn>> {
    let sample = SSH_SIGN_INS[of].lines().next().unwrap();
    let mut l: serde_json::Value = serde_json::from_str(sample).unwrap();
    l["event"]["openssh_login"][field] = to;
    match line(l.to_string().as_bytes()) {
        Ok(Line::File { kind: 5, event, .. }) => {
            let e = event?;
            assert_eq!(e.path, "");
            Some(e.ssh_sign_in.unwrap())
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_sign_in_over_ssh_is_read_with_no_path_and_one_that_cannot_be_judged_is_unreadable() {
    let read = |of, success, result_type, name: &str, user_id, address: &str, kind| {
        let want = SshSignIn {
            success,
            result_type: Some(result_type),
            username: Some(name.into()),
            user_id,
            source_address: Some(address.into()),
            source_address_type: Some(kind),
        };
        assert_eq!(
            sign_in(of, "success", success.into()).as_deref(),
            Some(&want)
        );
    };
    read(0, true, 2, "example", Some(501), "192.0.2.10", 1);
    read(1, false, 9, "no-such-user", None, "::1", 2);
    // Neither rule could tell it, or its finding would be about no account.
    let null = serde_json::Value::Null;
    assert_eq!(sign_in(0, "success", null.clone()), None);
    assert_eq!(sign_in(0, "username", null.clone()), None);
    assert_eq!(sign_in(0, "username", "".into()), None);
    // A refused one counts whatever its name.
    assert_eq!(sign_in(1, "username", null).unwrap().username, None);
}

#[test]
fn an_accepted_sign_in_is_known_by_its_account_and_one_form_of_its_address_and_a_refused_one_by_none()
 {
    let who = |address: Option<&str>| {
        SshSignIn {
            success: true,
            username: Some("example".into()),
            source_address: address.map(String::from),
            ..SshSignIn::default()
        }
        .who()
        .unwrap()
    };
    for (address, want) in [
        (Some("192.0.2.10"), "192.0.2.10"),
        (Some("::ffff:192.0.2.10"), "192.0.2.10"),
        (Some("2001:DB8:0::1"), "2001:db8::1"),
        // Two computers on two links may have one address.
        (Some("fe80::1%en0"), "fe80::1%en0"),
        (Some("FE80:0::1%en1"), "fe80::1%en1"),
        (Some("fe80::1%abcdefgh12345678"), "fe80::1%abcdefgh12345678"),
        (None, "none"),
        (Some(""), "none"),
        // `printf invented | shasum -a 256`.
        (Some("invented"), "sha256:80914f0274ced542"),
    ] {
        assert_eq!(who(address), format!("example@{want}"), "{address:?}");
    }
    // A text that is no address, or an address with another scope, is told from every other
    // and never given.
    let texts = [
        "none",
        "/invented/socket",
        "invented%en0",
        "192.0.2.10%en0",
        "fe80::1%",
        "fe80::1%en-0",
        "fe80::1%abcdefgh123456789",
    ];
    let ids: std::collections::BTreeSet<String> = texts.map(|t| who(Some(t))).into();
    assert_eq!(ids.len(), texts.len());
    for id in &ids {
        assert!(id.starts_with("example@sha256:"), "{id}");
        assert_eq!(id.len(), "example@sha256:".len() + 16);
    }
    assert_eq!(sign_in(1, "username", "x".into()).unwrap().who(), None);
}

#[test]
fn how_a_sign_in_ended_and_where_from_are_given_by_the_names_of_macos_s_header() {
    use crate::contract::v1::{self, SourceAddressType as T, SshSignInResult as R};
    let given = |result: Option<i64>, address: Option<i64>| {
        let event = Evidence::File(FileEvent {
            action: "openssh_login",
            ssh_sign_in: Some(Box::new(SshSignIn {
                result_type: result,
                source_address_type: address,
                ..SshSignIn::default()
            })),
            ..FileEvent::default()
        });
        let args = crate::secrets::Args(Vec::new());
        match crate::matches::event_cut(&event, &args, &Default::default()).body {
            Some(v1::event::Body::SshSignIn(s)) => (s.result(), s.source_address_type()),
            other => panic!("{other:?}"),
        }
    };
    let results = [
        R::LoginExceedMaxtries,
        R::LoginRootDenied,
        R::AuthSuccess,
        R::AuthFailNone,
        R::AuthFailPasswd,
        R::AuthFailKbdint,
        R::AuthFailPubkey,
        R::AuthFailHostbased,
        R::AuthFailGssapi,
        R::InvalidUser,
        R::Unspecified,
    ];
    for (n, want) in (0..).zip(results) {
        assert_eq!(given(Some(n), None).0, want, "{n}");
    }
    let kinds = [T::None, T::Ipv4, T::Ipv6, T::NamedSocket, T::Unspecified];
    for (n, want) in (0..).zip(kinds) {
        assert_eq!(given(None, Some(n)).1, want, "{n}");
    }
    assert_eq!(given(None, None), (R::Unspecified, T::Unspecified));
}

#[test]
fn the_answer_of_matches_tells_what_each_item_is_and_the_team_that_signed_its_app() {
    use crate::contract::v1::{self, LaunchItemType as T};
    // `es_btm_item_type_t`, by its number, and one this build does not know.
    let types = [
        (0, T::UserItem),
        (1, T::App),
        (2, T::LoginItem),
        (3, T::Agent),
        (4, T::Daemon),
        (9, T::Unspecified),
    ];
    let dir = crate::common::Scratch::new("launch-item-types");
    let root = dir.join("root");
    let now = crate::figures::now_secs();
    crate::events::installed_lists(&root, now);
    std::fs::create_dir_all(root.join(LOG)).unwrap();
    let sample = LAUNCH_ITEMS[1].lines().nth(1).unwrap();
    let mut text = String::new();
    for (seq, (number, _)) in types.iter().enumerate() {
        let mut l: serde_json::Value = serde_json::from_str(sample).unwrap();
        l["seq_num"] = json!(seq);
        let e = &mut l["event"]["btm_launch_item_add"];
        e["item"]["item_type"] = json!(number);
        e["app"]["team_id"] = json!("EXAMPLE123");
        text += &format!("{l}\n");
    }
    let name = "exec-20261222T100000-20261222T100000.jsonl";
    std::fs::write(root.join(LOG).join(name), text).unwrap();
    let store = dir.join("store.db");
    let mut conn = crate::store::open_or_make(&store).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read(
        &tx,
        "events-1",
        "machine:mac",
        &root,
        now,
        tidy_job(&root),
        None,
    )
    .unwrap();
    tx.commit().unwrap();
    let args = crate::matches::MatchesArgs {
        store,
        form: crate::answer::Form::Json,
        after: None,
        limit: 100,
        single: false,
        system_root: root.to_path_buf(),
    };
    let answer = crate::matches::read(&args, now).ok().unwrap();
    let told: Vec<(i32, Option<String>)> = (answer.matches.iter())
        .map(|m| match m.event.as_ref().and_then(|e| e.body.as_ref()) {
            Some(v1::event::Body::FileEvent(e)) => {
                let i = e.launch_item.as_ref().unwrap();
                (i.r#type, i.app.as_ref().unwrap().team_id_text.clone())
            }
            other => panic!("{other:?}"),
        })
        .collect();
    let want = types.map(|(_, t)| (t as i32, Some("EXAMPLE123".to_string())));
    assert_eq!(told, want);
}
