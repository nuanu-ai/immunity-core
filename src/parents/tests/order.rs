//! The promises about what was missed, at a loss, a restart and before the oldest line kept, and
//! about starts read out of the order of their pid versions (`event_log::parent::Order`).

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
    // Just below the version that bounds what was lost, and just above it.
    let forked_at = |version| {
        exec(8, 404, 9600, "/usr/bin/git")
            .by(401, 9401)
            .before("/bin/zsh", version)
    };
    assert_eq!(then(forked_at(9521)), nothing);
    assert_eq!(
        then(forked_at(9523)),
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

/// What ran before the oldest line kept is no longer in the log, and nothing need show that it drew a
/// version above that line's: here pid 402 ran `env` at 104 in start 40, which has left the log, and
/// the versions kept rise. Its image is not taken for its parent's.
#[test]
fn a_process_whose_earlier_exec_left_the_log_is_never_given_its_image_as_the_parent() {
    let log = Log::new("parents-left-the-log");
    let next = exec(42, 402, 105, "/usr/bin/git").by(401, 90);
    log.add(
        F1,
        &lines(&[
            exec(41, 301, 102, "/bin/ls"),
            next.before("/usr/bin/env", 104),
        ]),
    );
    let p = log.parent(F1, 1);
    assert_eq!(
        (p.found, p.program, p.cause),
        (Found::Nothing, None, Some(Cause::ParentStartNotInLog))
    );
}

/// A child forked after what was missed is bounded keeps its image at fork across an `exec` of its
/// own.
#[test]
fn a_child_forked_after_the_bound_keeps_its_parent_across_another_exec() {
    let log = Log::proven("parents-after-bound");
    let env = exec(2, 402, 9403, "/usr/bin/env").by(401, 8500);
    let python = exec(3, 402, 9404, "/usr/bin/python3").by(401, 8500);
    log.add(
        F1,
        &lines(&[earlier(1), env, python.before("/usr/bin/env", 9403)]),
    );
    for n in [1, 2] {
        let p = log.parent(F1, n);
        assert_eq!(
            (p.found, program(&p)),
            (Found::ImageAtFork, Some("/bin/zsh")),
            "{n}"
        );
    }
}

/// Only another `exec` of the same process bounds what was missed: a start that replaces an image not
/// read since says nothing, and nor does one at a pid read since that replaces another image.
#[test]
fn a_start_that_replaces_an_image_not_read_since_never_bounds_what_was_missed() {
    let log = Log::new("parents-no-bound");
    log.add(
        F1,
        &lines(&[
            exec(1, 301, 9000, "/bin/ls"),
            exec(2, 301, 9010, "/bin/cat").before("/bin/zsh", 9009),
            exec(3, 302, 9020, "/bin/cat").before("/bin/ls", 9000),
            exec(4, 402, 9403, "/usr/bin/git").by(401, 8500),
        ]),
    );
    let p = log.parent(F1, 3);
    assert_eq!(
        (p.found, p.cause),
        (Found::Nothing, Some(Cause::ParentStartNotInLog))
    );
}

/// A restart misses what ran before it, so no image at fork is given until a process read after the
/// restart ran another `exec`; after that it is, for a fork drawn later. The cause of the others
/// is the restart, also with starts out of order: nothing was lost.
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
    assert_eq!(around(&[chain.clone(), child(4, 9121)]), known);
    // Out of order again, once bounded, and another process that ran two: nothing more is missed.
    let again = [
        chain,
        exec(4, 303, 9300, "/bin/ls"),
        exec(5, 304, 9298, "/bin/ls"),
        exec(6, 303, 9310, "/bin/cat").before("/bin/ls", 9300),
    ];
    assert_eq!(around(&[&again[..], &[child(7, 9150)]].concat()), known);
}
