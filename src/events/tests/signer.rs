use super::*;

/// A program start as the filter writes one, whose program started has the signer `signer`: the
/// keys `signing_id`, `team_id`, `is_platform_binary` and `codesigning_flags` of
/// `event.exec.target`, as JSON members, or none of them.
fn start_signed(signer: &str) -> ProcessStart {
    match line_of(&start_line(signer)) {
        Line::Exec { start, .. } => *start,
        other => panic!("{other:?}"),
    }
}

fn start_line(signer: &str) -> String {
    format!(
        r#"{{"schema_version":1,"version":10,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/zsh"}},"audit_token":{{"pid":401,"pidversion":9401}},"start_time":"2026-10-04T00:00:01.900000Z","signing_id":"com.apple.zsh","team_id":null,"is_platform_binary":true,"codesigning_flags":570522385}},"event":{{"exec":{{"args":["tool"],"cwd":{{"path":"/Users/example"}},"script":null,"target":{{"executable":{{"path":"/Users/example/bin/tool"}},"audit_token":{{"pid":402,"euid":501,"pidversion":9402}},"start_time":"2026-10-04T00:00:01.900000Z","parent_audit_token":{{"pid":401,"pidversion":9401}},"ppid":401{signer}}}}}}}}}"#
    )
}

/// A file created by a process with the signer `signer`, as `start_signed` gives one, in the
/// members of `process`.
fn file_signed(signer: &str) -> FileEvent {
    match line_of(&file_line(signer)) {
        Line::File {
            event: Some(event), ..
        } => *event,
        other => panic!("{other:?}"),
    }
}

/// The line of `file_signed`.
fn file_line(signer: &str) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:03.000003Z","process":{{"executable":{{"path":"/Users/example/bin/tool"}},"audit_token":{{"pid":403,"pidversion":9403}},"start_time":"2026-10-04T00:00:01.900000Z"{signer}}},"event":{{"create":{{"destination":"/Users/example/a"}}}}}}"#
    )
}

fn line_of(line: &str) -> Line {
    crate::event_log::decode::line(line.as_bytes()).unwrap()
}

/// The signer's members of a line: its signing id, team id, whether it is a platform binary and
/// its code-signing flags, each as JSON.
fn signer(signing_id: &str, team: &str, platform: &str, flags: &str) -> String {
    format!(
        r#","signing_id":{signing_id},"team_id":{team},"is_platform_binary":{platform},"codesigning_flags":{flags}"#
    )
}

/// What Elastic's two fields are given as on a start and on a file event.
fn given_start(s: &ProcessStart) -> [Option<String>; 2] {
    let take = |name: &str| (ECS_FIELDS.iter().find(|(n, _)| *n == name).unwrap().1)(s);
    [
        take("process.code_signature.exists"),
        take("process.code_signature.trusted"),
    ]
}

fn given_file(f: &FileEvent) -> [Option<String>; 2] {
    let take = |name: &str| (FILE_ECS_FIELDS.iter().find(|(n, _)| *n == name).unwrap().1)(f, "");
    [
        take("process.code_signature.exists"),
        take("process.code_signature.trusted"),
    ]
}

// The kernel's flags as the invented lines give them (`kern/cs_blobs.h`): `CS_SIGNED`,
// `CS_VALID`, `CS_ADHOC` and `CS_PLATFORM_BINARY`, with `CS_HARD` and
// `CS_KILL` beside them as a real process has.
const SIGNED: u32 = 0x2000_0000;
const VALID: u32 = 0x1;
const ADHOC: u32 = 0x2;
const PLATFORM: u32 = 0x400_0000;
const HARD_KILL: u32 = 0x300;

#[test]
fn whether_a_process_is_signed_and_trusted_is_given_from_its_signer_on_a_start_and_a_file_event() {
    // `trusted` is true only on the kernel's word that the code is Apple's; a team's signature,
    // whose chain the log does not give, is not known, as is anything the flags contradict, and
    // both are not known where a line that keeps the signer gives no flags.
    let id = r#""com.example.tool""#;
    let team = r#""EXAMPLE123""#;
    let flags = |f: u32| (f | HARD_KILL).to_string();
    let (yes, no) = (Some("true".to_string()), Some("false".to_string()));
    // The first six as `eslogger exec` printed `event.exec.target` on macOS 26 on a test Mac,
    // flags and all; the rest are made from the same bits.
    let cases: [(&str, String, [Option<String>; 2]); 15] = [
        (
            "a program of macOS",
            signer(r#""com.apple.ls""#, "null", "true", "637606673"),
            [yes.clone(), yes.clone()],
        ),
        (
            "built on the Mac, signed by the linker",
            signer(id, "null", "false", "570556931"),
            [yes.clone(), no.clone()],
        ),
        (
            "signed ad hoc by hand",
            signer(id, "null", "false", "570425859"),
            [yes.clone(), no.clone()],
        ),
        (
            "Developer ID, notarized",
            signer(id, team, "false", "570495761"),
            [yes.clone(), None],
        ),
        (
            "no signature",
            signer("null", "null", "false", "0"),
            [no.clone(), no.clone()],
        ),
        (
            "ad hoc, then one byte appended to the file: the flags do not show it",
            signer(id, "null", "false", "570425859"),
            [yes.clone(), no.clone()],
        ),
        (
            "signed by a certificate with no team, not ad hoc: its chain is not known",
            signer(id, "null", "false", &flags(SIGNED | VALID)),
            [yes.clone(), None],
        ),
        (
            "a team's signature, no longer valid",
            signer(id, team, "false", &flags(SIGNED)),
            [yes.clone(), None],
        ),
        (
            "a platform binary not valid",
            signer(
                r#""com.apple.ls""#,
                "null",
                "true",
                &flags(SIGNED | PLATFORM),
            ),
            [yes.clone(), None],
        ),
        (
            "ad hoc with a team",
            signer(id, team, "false", &flags(SIGNED | VALID | ADHOC)),
            [yes.clone(), None],
        ),
        (
            "a platform binary to Endpoint Security and not to the kernel",
            signer(r#""com.apple.ls""#, "null", "true", &flags(SIGNED | VALID)),
            [yes.clone(), None],
        ),
        (
            "a team without a signature",
            signer("null", team, "false", &flags(0)),
            [None, None],
        ),
        (
            "a signing id without a signature",
            signer(id, "null", "false", &flags(0)),
            [None, None],
        ),
        (
            "flags null",
            signer(id, "null", "true", "null"),
            [None, None],
        ),
        ("flags not on the line", String::new(), [None, None]),
    ];
    for (what, members, expected) in cases {
        assert_eq!(
            given_start(&start_signed(&members)),
            expected,
            "start: {what}"
        );
        assert_eq!(given_file(&file_signed(&members)), expected, "file: {what}");
    }
}

#[test]
fn a_gatekeeper_override_gives_rules_no_signer() {
    // As it gives no process: neither field is there, and neither is a field not known.
    let mut f = file_signed(&signer(
        r#""com.apple.ls""#,
        "null",
        "true",
        &(SIGNED | VALID | PLATFORM).to_string(),
    ));
    f.action = "gatekeeper_user_override";
    assert_eq!(given_file(&f), [None, None]);
    assert_eq!(f.signature(), None);
}

#[test]
fn trusted_is_true_only_on_the_kernel_s_word_that_the_code_is_apple_s() {
    // Over every combination of the flags read, a signing id or none, a team or none, and either
    // word for a platform binary. Trusted only where the kernel holds the code valid and a
    // platform binary, not ad hoc and of no team, and Endpoint Security does not say otherwise.
    // Not trusted only where no chain can stand behind it. Signed wherever the kernel says so,
    // and not signed only where nothing on the line speaks of a signature.
    let bits = [SIGNED, VALID, ADHOC, PLATFORM];
    for set in 0..1u32 << bits.len() {
        let f = (0..bits.len())
            .filter(|i| set & 1 << i != 0)
            .fold(HARD_KILL, |f, i| f | bits[i]);
        for id in [None, Some(""), Some("com.example.tool")] {
            for team in [None, Some(""), Some("EXAMPLE123")] {
                for platform in [None, Some(false), Some(true)] {
                    let s = signature(id, team, platform, Some(i64::from(f)));
                    let case = format!("{f:#x} {id:?} {team:?} {platform:?}");
                    let (signed, adhoc) = (f & SIGNED != 0, f & ADHOC != 0);
                    let no_team = team.is_none_or(str::is_empty);
                    let apple = f & (SIGNED | VALID | PLATFORM) == SIGNED | VALID | PLATFORM
                        && !adhoc
                        && no_team
                        && platform != Some(false);
                    assert_eq!(s.trusted == Some(true), apple, "{case}");
                    let plain = no_team && f & PLATFORM == 0 && platform != Some(true);
                    let bare = plain && !adhoc && id.is_none_or(str::is_empty);
                    let no_chain = match signed {
                        true => plain && adhoc,
                        false => bare,
                    };
                    assert_eq!(s.trusted == Some(false), no_chain, "{case}");
                    let exists = match signed {
                        true => Some(true),
                        false => bare.then_some(false),
                    };
                    assert_eq!(s.exists, exists, "{case}");
                }
            }
        }
    }
    for flags in [None, Some(-1), Some(i64::from(u32::MAX) + 1)] {
        let s = signature(None, None, Some(true), flags);
        assert_eq!((s.exists, s.trusted), (None, None), "{flags:?}");
    }
}

#[test]
fn a_replay_counts_a_file_event_a_rule_could_not_judge_apart_from_the_program_starts() {
    // A file written by a process with a team's signature, and a rule of Elastic's about file
    // events that reads `trusted`: the rule could not judge it, and that is a file event of the
    // count, never a program start.
    let text = format!(
        "title: Invented untrusted\nid: 00000000-0000-4000-8000-000000000003\nstatus: test\n\
         level: high\nlogsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
         detection:\n  s1: {{\"process.code_signature.trusted\": [false]}}\n  \
         condition: \"s1\"\n{}",
        crate::sigma::testing::record_of(&crate::sigma::ELASTIC, "\"high\"", "")
    );
    let rules: &'static Rules = Box::leak(Box::new(Rules::load_as(
        &crate::sigma::ELASTIC,
        &[("untrusted.yml", Box::leak(text.into_boxed_str()))],
    )));
    let root = installed("signer-replay");
    let team = signer(
        r#""com.example.tool""#,
        r#""EXAMPLE123""#,
        "false",
        &(SIGNED | VALID | HARD_KILL).to_string(),
    );
    let now = 1_791_090_000;
    let name = "exec-20261004T000013-20261004T000000.jsonl";
    write_at(&root, name, &(file_line(&team) + "\n"), now - 100);
    let Replay::Read { not_judged, .. } = replay_with_budget(&root, now, rules, u64::MAX, |_| {})
    else {
        panic!("the log was not read");
    };
    let counted: Vec<NotJudged> = not_judged.values().map(|(_, c)| *c).collect();
    let one_file_event = NotJudged {
        starts: 0,
        file_events: 1,
    };
    assert_eq!(counted, [one_file_event]);
    let both = NotJudged {
        starts: 2,
        file_events: 1,
    };
    assert_eq!(both.rows(), 3);
}

#[test]
fn a_parent_s_own_line_gives_the_same_signer_fields_as_a_start() {
    use crate::parents::{Found, LinePlace, Parent, read_args};
    let root = installed("parent-signer");
    let file = "exec-20261004T000013-20261004T000000.jsonl";
    let mut offset = 0;
    let id = r#""com.example.tool""#;
    for (members, signing, team) in [
        (
            signer(id, r#""EXAMPLE123""#, "false", "570495761"),
            Some("com.example.tool"),
            Some("EXAMPLE123"),
        ),
        (
            signer(r#""com.apple.ls""#, "null", "true", "637606673"),
            Some("com.apple.ls"),
            None,
        ),
        (
            signer(id, "null", "false", "570425859"),
            Some("com.example.tool"),
            None,
        ),
        (signer("null", "null", "false", "0"), None, None),
        (
            signer(id, r#""EXAMPLE123""#, "false", "0"),
            Some("com.example.tool"),
            Some("EXAMPLE123"),
        ),
        (String::new(), None, None),
    ] {
        let line = start_line(&members) + "\n";
        write_at(&root, file, &line, 1_791_090_000);
        let start = start_signed(&members);
        let mut child = start_signed("");
        let mut parent = Parent {
            found: Found::OwnStart,
            program: Some(start.executable.as_str().into()),
            cause: None,
            at: Some(LinePlace {
                file: file.into(),
                inode: root.join(LOG).join(file).metadata().unwrap().ino(),
                offset,
            }),
            args: None,
            signer: None,
        };
        let token = Identity {
            pid: Some(start.pid),
            pid_version: start.who.pid_version,
            ..Default::default()
        };
        assert_eq!(
            read_args(&root, &mut parent, &token, true).unwrap(),
            line.len()
        );
        assert_eq!(parent.args.as_ref(), Some(&start.args));
        assert_eq!(parent.signer.is_some(), !members.is_empty());
        child.parent_seen = Some(Box::new(parent));
        let take = |s, field: &str| (ECS_FIELDS.iter().find(|(n, _)| *n == field).unwrap().1)(s);
        let [exists, trusted] = given_start(&start);
        for (field, expected) in [
            ("team_id", team.map(String::from)),
            ("signing_id", signing.map(String::from)),
            ("exists", exists),
            ("trusted", trusted),
        ] {
            assert_eq!(
                take(&start, &format!("process.code_signature.{field}")),
                expected
            );
            assert_eq!(
                take(&child, &format!("process.parent.code_signature.{field}")),
                expected
            );
        }
        offset += line.len() as u64;
    }
}
