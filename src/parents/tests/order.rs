//! The promises about starts read out of the order of their pid versions, alone, around a loss and
//! after a restart (`event_log::parent::Order`).

use super::*;

/// A pid version not above the one it replaces is not the one counter's, so the table distrusts what
/// it read: no image at fork for a fork before that line, also where a chain proved the order.
#[test]
fn a_pid_version_not_above_the_one_it_replaces_takes_the_image_at_fork_away() {
    let child = exec(5, 402, 9600, "/usr/bin/git")
        .by(401, 9401)
        .before("/bin/zsh", 9450);
    let given = |version: i64, before: i64| {
        let log = Log::new("parents-order");
        log.add(
            F1,
            &lines(&[
                earlier(1),
                exec(2, 350, 9005, "/usr/bin/false").before("/usr/bin/true", 9000),
                exec(3, 301, 9500, "/bin/ls"),
                exec(4, 302, version, "/bin/ls").before("/bin/zsh", before),
                child.clone(),
            ]),
        );
        let p = log.parent(F1, 4);
        (p.found, p.cause)
    };
    assert_eq!(
        given(9550, 9549),
        (Found::ImageAtFork, Some(Cause::ParentStartNotInLog))
    );
    for before in [9560, 9550] {
        assert_eq!(
            given(9550, before),
            (Found::Nothing, Some(Cause::Lost)),
            "{before}"
        );
    }
}

/// Two starts that ran `exec` side by side reach the log in the other order than their pid versions
/// were drawn. Nothing was lost, so a later child whose parent only forked keeps its parent.
#[test]
fn starts_out_of_order_with_none_lost_leave_the_image_at_fork_known() {
    let log = Log::new("parents-side-by-side");
    let child = exec(6, 402, 9420, "/usr/bin/git").by(401, 9401);
    log.add(
        F1,
        &lines(&[
            earlier(1),
            exec(2, 350, 9005, "/usr/bin/false").before("/usr/bin/true", 9000),
            exec(3, 301, 9500, "/bin/ls"),
            exec(4, 302, 9498, "/bin/ls"),
            exec(5, 303, 9496, "/bin/ls"),
            child.before("/bin/zsh", 9402),
        ]),
    );
    let p = log.parent(F1, 5);
    assert_eq!(
        (p.found, program(&p), p.cause),
        (
            Found::ImageAtFork,
            Some("/bin/zsh"),
            Some(Cause::ParentStartNotInLog)
        )
    );
}

/// What the log lost may have drawn a version above every version read around the loss, so the image
/// a process had before its `exec` is not taken for its image at fork when an `exec` of its own may
/// be what was lost: not before a process read after the loss ran another `exec`, and after that
/// only for a version drawn later. Here pid 402 ran `env` at 9510 in the lost line 4, above 9500, the
/// highest read by then.
#[test]
fn a_process_whose_earlier_exec_was_lost_is_never_given_its_image_as_the_parent() {
    let env_then_git = |seq| {
        exec(seq, 402, 9600, "/usr/bin/git")
            .by(401, 9401)
            .before("/usr/bin/env", 9510)
    };
    let around = |after: &[S]| {
        let log = Log::new("parents-lost-exec");
        let mut all = vec![
            earlier(1),
            exec(2, 350, 9005, "/usr/bin/false").before("/usr/bin/true", 9000),
            exec(3, 301, 9500, "/bin/ls"),
        ];
        all.extend_from_slice(after);
        log.add(F1, &lines(&all));
        let p = log.parent(F1, all.len() - 1);
        (p.found, program(&p).map(str::to_string), p.cause)
    };
    let nothing = (Found::Nothing, None, Some(Cause::Lost));
    let slow = exec(5, 302, 9498, "/bin/ls");
    let job = exec(6, 303, 9520, "/usr/libexec/xpcproxy").by(1, 1);
    let agent = exec(7, 303, 9522, "/opt/example/agent")
        .by(1, 1)
        .before("/usr/libexec/xpcproxy", 9520);
    assert_eq!(around(&[slow.clone(), env_then_git(6)]), nothing);
    assert_eq!(
        around(&[slow.clone(), job.clone(), env_then_git(7)]),
        nothing
    );
    let proven = [slow, job, agent];
    let then = |s: S| around(&[&proven[..], &[s]].concat());
    assert_eq!(then(env_then_git(8)), nothing);
    // The last version the lost line may have drawn, and the first drawn after it.
    let forked_at = |version| {
        exec(8, 404, 9600, "/usr/bin/git")
            .by(401, 9401)
            .before("/bin/zsh", version)
    };
    assert_eq!(then(forked_at(9521)), nothing);
    assert_eq!(
        then(forked_at(9522)),
        (
            Found::ImageAtFork,
            Some("/bin/zsh".to_string()),
            Some(Cause::ParentStartNotInLog)
        )
    );
}

/// Only a process read after the latest loss bounds it: one read between two losses, or before the
/// only one, says nothing of what was lost after it.
#[test]
fn a_process_read_before_a_loss_never_bounds_it() {
    let log = Log::new("parents-two-losses");
    let child = exec(8, 402, 9600, "/usr/bin/git").by(401, 9401);
    log.add(
        F1,
        &lines(&[
            earlier(1),
            exec(3, 303, 9100, "/usr/bin/env"),
            // Start 4 is lost, and may have drawn any version up to what is read next.
            exec(5, 303, 9110, "/bin/ls").before("/usr/bin/env", 9100),
            exec(6, 304, 9120, "/bin/ls"),
            exec(7, 305, 9130, "/bin/ls"),
            child.before("/usr/bin/env", 9510),
        ]),
    );
    let p = log.parent(F1, 5);
    assert_eq!(
        (p.found, p.program, p.cause),
        (Found::Nothing, None, Some(Cause::Lost))
    );
}

/// A restart misses what ran before it. Starts out of order after it show that a missed one may lie
/// above the first line's version, so no image at fork is given until a process read after the
/// restart ran another `exec`; after that it is, for a fork drawn later, and the cause of the others
/// stays the restart: nothing was lost.
#[test]
fn starts_out_of_order_after_a_restart_are_never_taken_for_a_loss() {
    let child = |seq, version| {
        exec(seq, 402, 9600, "/usr/bin/git")
            .by(401, 9001)
            .before("/bin/zsh", version)
    };
    let around = |after: &[S]| {
        let log = Log::new("parents-restart-order");
        log.add(F1, &lines(&[earlier(1)]));
        let mut all = vec![
            exec(1, 301, 9100, "/usr/bin/env"),
            exec(2, 302, 9098, "/bin/ls"),
        ];
        all.extend_from_slice(after);
        log.add(RUN2, &lines(&all));
        let p = log.parent(RUN2, all.len() - 1);
        (p.found, p.cause)
    };
    let restart = (Found::Nothing, Some(Cause::Restart));
    let known = (Found::ImageAtFork, Some(Cause::ParentStartNotInLog));
    assert_eq!(around(&[child(3, 9150)]), restart);
    let chain = exec(3, 301, 9120, "/bin/ls").before("/usr/bin/env", 9100);
    assert_eq!(around(&[chain.clone(), child(4, 9119)]), restart);
    assert_eq!(around(&[chain.clone(), child(4, 9120)]), known);
    // Out of order again, once bounded, and another process that ran two: nothing more is missed.
    let again = [
        chain,
        exec(4, 303, 9300, "/bin/ls"),
        exec(5, 304, 9298, "/bin/ls"),
        exec(6, 303, 9310, "/bin/cat").before("/bin/ls", 9300),
    ];
    assert_eq!(around(&[&again[..], &[child(7, 9150)]].concat()), known);
}
