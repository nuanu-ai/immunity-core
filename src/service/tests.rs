use super::*;

#[test]
fn a_string_of_the_job_s_property_list_is_read_in_xml_and_in_binary_and_anything_else_is_unreadable()
 {
    // As `write_plist` writes it, and in the binary form another program may leave; a
    // label that is not a string, or none, is never taken as one.
    let dir = crate::common::Scratch::new("service-plist-string");
    let path = dir.join("job.plist");
    write_plist(
        &path,
        Path::new("/Users/example/immunity"),
        &dir,
        "org.example",
    )
    .unwrap();
    assert_eq!(plist_string(&path, "Label").ok().as_deref(), Some(LABEL));
    let binary = crate::plist::binary_of(&fs::read(&path).unwrap());
    fs::write(&path, binary).unwrap();
    assert_eq!(plist_string(&path, "Label").ok().as_deref(), Some(LABEL));
    for key in ["ProgramArguments", "ThrottleInterval", "Other"] {
        let failed = plist_string(&path, key).err().unwrap();
        assert_eq!(failed.code, "unreadable", "{key}");
    }
}

fn parsed(args: &[&str]) -> Result<ServiceArgs, String> {
    let mut options = Options::default();
    parse(Verb::On, args.iter().map(|a| a.to_string()), &mut options)
}

/// The stand-in and the home named are the ones used, and only without both is it the
/// system's launchctl and the account's home: the promise every test of these commands rests
/// on, so that none reaches the real launchd or the real home folder.
#[test]
fn the_launchctl_and_home_named_are_the_ones_used_and_the_system_s_only_without_both() {
    let named = parsed(&[
        "--launchctl",
        "/invented/launchctl",
        "--home",
        "/Users/example",
        "--json",
    ])
    .unwrap();
    assert_eq!(named.launchctl, Path::new("/invented/launchctl"));
    assert_eq!(named.home.as_deref(), Some(Path::new("/Users/example")));
    assert_eq!(named.form, Form::Json);
    let neither = parsed(&[]).unwrap();
    assert_eq!(neither.launchctl, Path::new(LAUNCHCTL));
    assert_eq!(neither.home, None);
    assert!(parsed(&["--store", "/invented/store.db"]).is_err());
}

/// The account's home is the one in the user database, as `id -P` prints its entry; an
/// account with no entry has none.
#[test]
fn the_account_s_home_is_the_one_in_the_user_database() {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let out = std::process::Command::new("/usr/bin/id")
        .arg("-P")
        .output()
        .unwrap();
    let entry = String::from_utf8(out.stdout).unwrap();
    // name:password:uid:gid:class:change:expire:gecos:home:shell
    let home = entry.trim_end().split(':').nth(8).unwrap();
    assert_eq!(account_home(uid), Some(PathBuf::from(home)));
    assert_eq!(account_home(4_000_000_000), None);
}

/// A stand-in launchctl with the account's real home would act on the real job's files.
#[test]
fn a_stand_in_launchctl_without_a_home_is_a_misuse() {
    assert!(parsed(&["--launchctl", "/invented/launchctl"]).is_err());
}

/// A home of one's choosing with the real launchd would stop the real job and report on
/// files that are not its own.
#[test]
fn a_home_without_a_stand_in_launchctl_is_a_misuse() {
    assert!(parsed(&["--home", "/Users/example"]).is_err());
}

fn write_stand_in(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// A stand-in launchctl and a temporary home folder: the stand-in keeps whether the job is
/// loaded in a file beside itself, and runs nothing.
fn stand_in(dir: &Path) -> (PathBuf, PathBuf) {
    let launchctl = dir.join("launchctl");
    write_stand_in(
        &launchctl,
        r#"dir=$(dirname "$0")
case "$1" in
print) case "$2" in */*/*) [ -f "$dir/loaded" ] || exit 113 ;; *) true ;; esac ;;
bootout) rm -f "$dir/loaded" ;;
enable) true ;;
bootstrap) cp "$3" "$dir/loaded" ;;
*) exit 2 ;;
esac"#,
    );
    let home = dir.join("home");
    fs::create_dir(&home).unwrap();
    (launchctl, home)
}

/// Runs `call` again for a while when it is refused as busy. Nothing opens a test's own home
/// but the test, so what holds its lock then is the test's own lock of a call before: a child
/// that another test's thread is starting holds every descriptor of this process until it
/// execs, and a flock belongs to the open file. A busy refusal changes nothing, so asking
/// again weakens no promise.
fn settled(mut call: impl FnMut() -> Result<v1::Service, Failed>) -> Result<v1::Service, Failed> {
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        match call() {
            Err(f) if f.code == "busy" && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

fn done(call: impl FnMut() -> Result<v1::Service, Failed>) -> v1::Service {
    match settled(call) {
        Ok(m) => m,
        Err(f) => panic!("{}: {} {}", f.code, f.message, f.detail),
    }
}

fn refused(call: impl FnMut() -> Result<v1::Service, Failed>) -> Failed {
    match settled(call) {
        Ok(m) => panic!("expected failure, got {m:?}"),
        Err(f) => f,
    }
}

/// Below the command line, with the judgement given: a core only root can replace is run
/// where it is, the copy an earlier `on` left goes, and `off` leaves the core and says where
/// it is.
#[test]
fn a_core_only_root_can_replace_is_run_where_it_is_and_off_leaves_it() {
    use std::io::Write;
    let dir = crate::common::Scratch::new("service-in-place");
    let (launchctl, home) = stand_in(&dir);
    // A watcher that watches the store, so that `on` answers at once.
    let folder = home.join(crate::store::STORE_FOLDER);
    fs::create_dir_all(&folder).unwrap();
    crate::store::open_or_make(&folder.join(crate::store::STORE_FILE)).unwrap();
    let mut lock = crate::store::lock_watch(&folder).unwrap().unwrap();
    let since = crate::figures::now_secs() - 1;
    write!(lock, "{since}\nheartbeat\nready").unwrap();
    let copy = folder.join(BIN).join(PROGRAM);
    let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));

    let m = done(|| on(&launchctl, Some(&home), |_| false));
    assert_eq!((m.in_place, m.watching), (Some(false), Some(true)));
    assert!(copy.is_file());
    let core = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let m = done(|| on(&launchctl, Some(&home), |_| true));
    assert_eq!((m.in_place, m.loaded), (Some(true), true));
    assert_eq!(Path::new(&m.program_path_text), core);
    let read = crate::plist::texts_at(&plist, &["ProgramArguments"]);
    let Ok(Some(read)) = read else { panic!() };
    let [(_, crate::plist::Text::List(arguments))] = &read[..] else {
        panic!()
    };
    assert_eq!(arguments[0].as_deref().map(Path::new), Some(&*core));
    assert!(!copy.exists() && !folder.join(BIN).exists());

    let m = done(|| off(&launchctl, Some(&home), |_| true));
    assert_eq!((m.installed, m.in_place), (false, Some(true)));
    assert_eq!(Path::new(&m.program_path_text), core);
    assert!(core.is_file() && !plist.exists() && !dir.join("loaded").exists());
}

/// Any program of the account can write the property list, so `off` takes no path from it:
/// a property list naming another file changes nothing the command prints or returns about
/// what to remove, and that file stays.
#[test]
fn a_property_list_naming_another_file_changes_nothing_off_says_about_what_to_remove() {
    let dir = crate::common::Scratch::new("service-plist-names-another");
    let (launchctl, home) = stand_in(&dir);
    let copy = home
        .join(crate::store::STORE_FOLDER)
        .join(BIN)
        .join(PROGRAM);
    let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
    let other = dir.join("other");
    fs::write(&other, "not the core").unwrap();
    let core = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    for (in_place, program) in [(false, copy.clone()), (true, core)] {
        done(|| on(&launchctl, Some(&home), |_| in_place));
        let named = other.to_str().unwrap();
        plutil(
            &["-replace", "ProgramArguments.0", "-string", named],
            &plist,
        )
        .unwrap();

        let m = done(|| off(&launchctl, Some(&home), |_| in_place));
        assert_eq!(
            (m.in_place, Path::new(&m.program_path_text)),
            (Some(in_place), &*program)
        );
        assert!(!format!("{m:?}").contains(named));
        let said = crate::after_run::service(&m, &crate::screen::Screen::pipe());
        assert!(!said.contains(named) && !said.contains("rm "), "{said}");
        assert!(other.is_file() && !copy.exists() && !plist.exists());
    }
}

const DIR: u32 = libc::S_IFDIR as u32;
const FILE: u32 = libc::S_IFREG as u32;
const STICKY: u32 = libc::S_ISVTX as u32;

fn part(uid: u32, mode: u32) -> Part {
    Part { uid, mode }
}

/// `/usr/local/bin/immunity` as a package would leave it, owned by root all the way, with the
/// folder that holds the file and the file given.
fn package(bin: Part, file: Part) -> Vec<Part> {
    vec![
        part(0, DIR | 0o755),
        part(0, DIR | 0o755),
        part(0, DIR | 0o755),
        bin,
        file,
    ]
}

/// The job runs a core where it is only when nobody but root can replace it; any other owner,
/// and any folder or file a group or anyone may write, make it one to copy, whoever runs the
/// command.
#[test]
fn a_core_is_run_where_it_is_only_when_nobody_but_root_can_replace_it() {
    let root_dir = part(0, DIR | 0o755);
    let root_file = part(0, FILE | 0o755);
    assert!(root_only_parts(&package(root_dir, root_file)));
    // A folder its group may write, as `/Applications` is, root:admin 0775.
    assert!(!root_only_parts(&package(part(0, DIR | 0o775), root_file)));
    // Folders owned by another account than root, whatever their mode.
    assert!(!root_only_parts(&package(
        part(502, DIR | 0o755),
        root_file
    )));
    let build = vec![
        root_dir,
        root_dir,
        part(502, DIR | 0o700),
        root_dir,
        root_file,
    ];
    assert!(!root_only_parts(&build));
    // A file of another owner, and one its group or anyone may write.
    assert!(!root_only_parts(&package(
        root_dir,
        part(501, FILE | 0o555)
    )));
    assert!(!root_only_parts(&package(root_dir, part(0, FILE | 0o775))));
    assert!(!root_only_parts(&package(root_dir, part(0, FILE | 0o757))));
    // A sticky folder anyone may write passes for a part of root's inside it; not sticky, it
    // does not, and a sticky file is still a file anyone may write.
    let tmp = part(0, DIR | STICKY | 0o777);
    assert!(root_only_parts(&package(tmp, root_file)));
    assert!(!root_only_parts(&package(tmp, part(501, FILE | 0o755))));
    assert!(!root_only_parts(&package(
        part(502, DIR | STICKY | 0o777),
        root_file
    )));
    assert!(!root_only_parts(&package(part(0, DIR | 0o777), root_file)));
    assert!(!root_only_parts(&package(
        root_dir,
        part(0, FILE | STICKY | 0o777)
    )));
    // A link left on the way: the path was not resolved. Nothing to judge: copied.
    let mut linked = package(root_dir, root_file);
    linked[3] = part(0, libc::S_IFLNK as u32 | 0o755);
    assert!(!root_only_parts(&linked));
    assert!(!root_only_parts(&[]));
}

/// A link on the way to the core is followed, and the parts it leads to are judged: a link in
/// a folder of the account's to a program of the system's is a core only root can replace,
/// and a file in that folder is not.
#[test]
fn a_link_on_the_way_is_followed_and_what_it_leads_to_is_judged() {
    let dir = crate::common::Scratch::new("service-link-to-core");
    let link = dir.join("core");
    std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
    assert!(root_only(&link));
    let own = dir.join("own");
    fs::write(&own, "invented core").unwrap();
    assert!(!root_only(&own));
    assert!(!root_only(&dir.join("absent")));
}

/// Limits for stand-ins meant to answer or end themselves with a signal after setup: far above
/// what a slow runner needs, and fast on a quick machine because each call ends as soon as the
/// stand-in exits.
fn answering(path: &Path) -> Launchctl<'_> {
    Launchctl {
        path,
        call_limit: Duration::from_secs(60),
        bootout_limit: Duration::from_secs(60),
        leaves_within: Duration::from_secs(60),
        refused_leaves_within: Duration::from_secs(60),
    }
}

/// Short limit for a stand-in whose first call is meant to hang and hit the timeout directly,
/// with no setup required before it sleeps.
fn hanging(path: &Path) -> Launchctl<'_> {
    Launchctl {
        call_limit: Duration::from_millis(200),
        bootout_limit: Duration::from_millis(200),
        ..answering(path)
    }
}

/// Holds the store's watcher lock as a live watcher does, so `on` answers without waiting
/// `WATCHER_WITHIN`.
fn watch_live(home: &Path) -> File {
    use std::io::Write;
    let folder = home.join(crate::store::STORE_FOLDER);
    fs::create_dir_all(&folder).unwrap();
    crate::store::open_or_make(&folder.join(crate::store::STORE_FILE)).unwrap();
    let mut lock = crate::store::lock_watch(&folder).unwrap().unwrap();
    write!(lock, "{}\nheartbeat\nready", crate::figures::now_secs() - 1).unwrap();
    lock
}

#[test]
fn job_state_tells_loaded_not_loaded_and_not_known_apart_and_off_removes_nothing_on_not_known() {
    let dir = crate::common::Scratch::new("service-job-state");
    let (launchctl, home) = stand_in(&dir);
    // Install once cleanly with a live watcher so plist, copy, and loaded marker all exist.
    let _watcher = watch_live(&home);
    let copy = home
        .join(crate::store::STORE_FOLDER)
        .join(BIN)
        .join(PROGRAM);
    let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
    let no_sw = Switch::for_home(Some(&home));
    done(|| on_with(answering(&launchctl), Some(&home), &no_sw, |_| false));
    assert!(plist.is_file() && copy.is_file() && dir.join("loaded").is_file());

    // Three answers of job_state: Loaded, NotLoaded (launchctl's no such service, 113), Unknown
    // (any other failure, or no answer).
    let job = format!("gui/501/{LABEL}");
    assert_eq!(answering(&launchctl).job_state(&job), JobState::Loaded);
    fs::remove_file(dir.join("loaded")).unwrap();
    assert!(matches!(
        answering(&launchctl).job_state(&job),
        JobState::NotLoaded(_)
    ));
    fs::write(dir.join("loaded"), "1").unwrap();

    // Another failure of print, a missing binary, a signaled and a timed-out print all answer
    // Unknown (never NotLoaded).
    let failing = dir.join("launchctl-fails");
    write_stand_in(
        &failing,
        "case \"$1:$2\" in print:*/*/*) exit 1 ;; print:*) exit 0 ;; esac",
    );
    assert!(matches!(
        answering(&failing).job_state(&job),
        JobState::Unknown(_)
    ));
    assert!(matches!(
        answering(&dir.join("no-such-launchctl")).job_state(&job),
        JobState::Unknown(_)
    ));
    let sig_tool = dir.join("launchctl-sig");
    write_stand_in(
        &sig_tool,
        "case \"$1:$2\" in print:*/*/*) kill -9 $$ ;; print:*) exit 0 ;; esac",
    );
    assert!(matches!(
        answering(&sig_tool).job_state(&job),
        JobState::Unknown(_)
    ));
    let hang_tool = dir.join("launchctl-hang");
    write_stand_in(&hang_tool, "exec /bin/sleep 30");
    assert!(matches!(
        hanging(&hang_tool).job_state(&job),
        JobState::Unknown(ref said) if said.contains("did not answer")
    ));

    // On Unknown from `print <job>`, a failure or no answer, `off` fails and removes nothing
    // (plist, installed copy, and loaded marker all stay).
    for tool in [&failing, &sig_tool] {
        let err = refused(|| off_with(answering(tool), Some(&home), &no_sw, |_| false));
        assert_eq!(err.code, "launchd_no_answer");
        assert!(plist.is_file() && copy.is_file() && dir.join("loaded").is_file());
    }

    // Same for `on` when `print <job>` does not answer: does not skip stop, does not remove
    // an earlier copy (even with in_place = true), and does not call bootstrap.
    let err = refused(|| on_with(answering(&sig_tool), Some(&home), &no_sw, |_| true));
    assert_eq!(err.code, "launchd_no_answer");
    assert!(plist.is_file() && copy.is_file() && dir.join("loaded").is_file());

    // When `print <domain>` does not answer, both `on` and `off` refuse with launchd_no_answer.
    let hang_domain = dir.join("launchctl-hang-domain");
    write_stand_in(&hang_domain, "exec /bin/sleep 30");
    for err in [
        refused(|| on_with(hanging(&hang_domain), Some(&home), &no_sw, |_| false)),
        refused(|| off_with(hanging(&hang_domain), Some(&home), &no_sw, |_| false)),
    ] {
        assert_eq!(err.code, "launchd_no_answer");
        assert!(err.detail.contains("did not answer"), "{}", err.detail);
    }
    assert!(plist.is_file() && copy.is_file() && dir.join("loaded").is_file());
}

#[test]
fn a_bootout_or_bootstrap_that_does_not_answer_asks_print_once_and_never_claims_launchd_was_told() {
    let dir = crate::common::Scratch::new("service-no-answer-outcome");
    let (launchctl, home) = stand_in(&dir);
    let _watcher = watch_live(&home);
    let copy = home
        .join(crate::store::STORE_FOLDER)
        .join(BIN)
        .join(PROGRAM);
    let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
    let no_sw = Switch::for_home(Some(&home));
    done(|| on_with(answering(&launchctl), Some(&home), &no_sw, |_| false));

    // SAFETY: geteuid has no preconditions.
    let domain = format!("gui/{}", unsafe { libc::geteuid() });
    let print_domain = format!("print:{domain}");
    let job = format!("{domain}/{LABEL}");
    let print_job = format!("print:{job}");
    let bootout = [
        print_domain.clone(),
        print_job.clone(),
        format!("bootout:{job}"),
        print_job.clone(),
    ];
    let bootstrap = [
        print_domain,
        print_job.clone(),
        format!("enable:{job}"),
        format!("bootstrap:{domain}"),
        print_job,
    ];

    // 1. bootout does not answer; follow-up print says: Loaded or Unknown.
    for (mode, want_on, want_off) in [
        ("loaded", "still loaded", "still loaded"),
        ("unknown", "may still be loaded", "may still be loaded"),
    ] {
        let calls = dir.join(format!("calls-bootout-{mode}"));
        let fake = dir.join(format!("launchctl-bootout-{mode}"));
        write_stand_in(
            &fake,
            &format!(
                "printf '%s\\n' \"$1:$2\" >> '{}'\n\
                 case \"$1:$2\" in\n\
                   print:*/*/*)\n\
                     if [ -f '{}/bootout-seen' ]; then\n\
                       case '{mode}' in\n\
                         loaded) exit 0 ;;\n\
                         unknown) kill -9 $$ ;;\n\
                       esac\n\
                     fi\n\
                     exit 0 ;;\n\
                   print:*) exit 0 ;;\n\
                   bootout:*) : > '{}/bootout-seen'; kill -9 $$ ;;\n\
                   *) exit 0 ;;\n\
                 esac",
                calls.display(),
                dir.display(),
                dir.display(),
            ),
        );
        let _ = fs::remove_file(dir.join("bootout-seen"));
        let err_off = refused(|| off_with(answering(&fake), Some(&home), &no_sw, |_| false));
        assert_eq!(err_off.code, "stop_failed");
        assert!(
            err_off.message.contains(want_off),
            "{mode}: {}",
            err_off.message
        );
        assert!(
            !err_off.message.contains("was told"),
            "{mode}: {}",
            err_off.message
        );
        if mode == "unknown" {
            assert!(
                err_off.detail.contains("bootout:") && err_off.detail.contains("print:"),
                "{}",
                err_off.detail
            );
        }
        assert!(plist.is_file() && copy.is_file());
        // Verify print was called once after bootout (print domain, print job, bootout, print job).
        let log = fs::read_to_string(&calls).unwrap();
        assert_eq!(log.lines().collect::<Vec<_>>(), bootout, "{mode}");

        let _ = fs::remove_file(dir.join("bootout-seen"));
        let _ = fs::remove_file(&calls);
        let err_on = refused(|| on_with(answering(&fake), Some(&home), &no_sw, |_| false));
        assert_eq!(err_on.code, "stop_failed");
        assert!(
            err_on.message.contains(want_on),
            "{mode}: {}",
            err_on.message
        );
        assert!(
            !err_on.message.contains("was told"),
            "{mode}: {}",
            err_on.message
        );
        if mode == "unknown" {
            assert!(
                err_on.detail.contains("bootout:") && err_on.detail.contains("print:"),
                "{}",
                err_on.detail
            );
        }
        let log = fs::read_to_string(&calls).unwrap();
        assert_eq!(log.lines().collect::<Vec<_>>(), bootout, "{mode}");
    }

    // 2. bootout answers 0, then print stops answering during the wait loop -> never treated
    // as stopped; off keeps plist and copy.
    let print_dies = dir.join("launchctl-print-dies");
    write_stand_in(
        &print_dies,
        &format!(
            "case \"$1:$2\" in\n\
               print:*/*/*)\n\
                 if [ -f '{0}/bootout-done' ]; then kill -9 $$; fi\n\
                 exit 0 ;;\n\
               print:*) exit 0 ;;\n\
               bootout:*) : > '{0}/bootout-done'; exit 0 ;;\n\
             esac",
            dir.display(),
        ),
    );
    let _ = fs::remove_file(dir.join("bootout-done"));
    let err_off = refused(|| off_with(answering(&print_dies), Some(&home), &no_sw, |_| false));
    assert_eq!(err_off.code, "stop_failed");
    assert!(
        err_off.message.contains("may still be loaded"),
        "{}",
        err_off.message
    );
    assert!(plist.is_file() && copy.is_file());
    let _ = fs::remove_file(dir.join("bootout-done"));
    let err_on = refused(|| on_with(answering(&print_dies), Some(&home), &no_sw, |_| false));
    assert_eq!(err_on.code, "stop_failed");
    assert!(
        err_on.message.contains("may still be loaded"),
        "{}",
        err_on.message
    );

    // 3. bootstrap does not answer; the job_state check that follows says NotLoaded or Unknown.
    for (mode, code, want) in [
        ("not_loaded", "not_loaded", "is not loaded"),
        ("unknown", "launchd_no_answer", "may be loaded"),
    ] {
        let calls = dir.join(format!("calls-boot-{mode}"));
        let fake = dir.join(format!("launchctl-boot-{mode}"));
        write_stand_in(
            &fake,
            &format!(
                "printf '%s\\n' \"$1:$2\" >> '{1}'\n\
                 case \"$1:$2\" in\n\
                   print:*/*/*)\n\
                     if [ -f '{0}/boot-seen' ]; then\n\
                       case '{mode}' in\n\
                         not_loaded) printf 'could not find service\\n' >&2; exit 113 ;;\n\
                         unknown) kill -9 $$ ;;\n\
                       esac\n\
                     fi\n\
                     exit 113 ;;\n\
                   print:*) exit 0 ;;\n\
                   enable:*) exit 0 ;;\n\
                   bootstrap:*) : > '{0}/boot-seen'; kill -9 $$ ;;\n\
                 esac",
                dir.display(),
                calls.display(),
            ),
        );
        let _ = fs::remove_file(dir.join("boot-seen"));
        let err = refused(|| on_with(answering(&fake), Some(&home), &no_sw, |_| false));
        assert_eq!(err.code, code, "{mode}");
        assert!(err.message.contains(want), "{mode}: {}", err.message);
        assert!(!err.message.contains("was told"), "{mode}: {}", err.message);
        if mode == "not_loaded" {
            assert!(
                err.detail.contains("ended by signal 9")
                    && !err.detail.contains("could not find service"),
                "expected bootstrap detail, got: {}",
                err.detail
            );
        } else {
            assert!(
                err.detail.contains("bootstrap:") && err.detail.contains("print:"),
                "{}",
                err.detail
            );
        }
        // print domain, print job (not loaded), enable, bootstrap, print job (once).
        let log = fs::read_to_string(&calls).unwrap();
        assert_eq!(log.lines().collect::<Vec<_>>(), bootstrap, "{mode}");
    }

    // 4. enable or post-bootstrap print not answering fails cleanly.
    let enable_hang = dir.join("launchctl-enable-hang");
    write_stand_in(
        &enable_hang,
        "case \"$1:$2\" in print:*/*/*) exit 113 ;; print:*) exit 0 ;; enable:*) kill -9 $$ ;; esac",
    );
    let err = refused(|| on_with(answering(&enable_hang), Some(&home), &no_sw, |_| false));
    assert_eq!(err.code, "not_loaded");
    assert!(
        err.message.contains("launchd did not answer"),
        "{}",
        err.message
    );

    let confirm_hang = dir.join("launchctl-confirm-hang");
    write_stand_in(
        &confirm_hang,
        &format!(
            "case \"$1:$2\" in\n\
               print:*/*/*)\n\
                 if [ -f '{0}/bootstrapped' ]; then kill -9 $$; fi\n\
                 exit 113 ;;\n\
               print:*) exit 0 ;;\n\
               enable:*) exit 0 ;;\n\
               bootstrap:*) : > '{0}/bootstrapped'; exit 0 ;;\n\
             esac",
            dir.display(),
        ),
    );
    let err = refused(|| on_with(answering(&confirm_hang), Some(&home), &no_sw, |_| false));
    assert_eq!(err.code, "launchd_no_answer");
    assert!(err.message.contains("may be loaded"), "{}", err.message);

    // 5. Bootout limit arithmetic (20 s ExitTimeOut + 10 s margin = 30 s), `bootout` hitting
    // `bootout_limit`, and `stop` waiting across multiple polls until the job leaves.
    assert_eq!(BOOTOUT_LIMIT, Duration::from_secs(30));
    let bootout_hang = dir.join("launchctl-bootout-hang");
    write_stand_in(
        &bootout_hang,
        "case \"$1\" in bootout) exec /bin/sleep 30 ;; print) exit 0 ;; esac",
    );
    let bootout_short = Launchctl {
        bootout_limit: Duration::from_millis(200),
        ..answering(&bootout_hang)
    };
    assert!(matches!(
        stop(bootout_short, &format!("gui/501/{LABEL}")),
        Err(StopFailed::BootoutNoAnswer { bootout, print_no_answer: None })
            if bootout.contains("did not answer")
    ));
    let delayed = dir.join("launchctl-delayed");
    write_stand_in(
        &delayed,
        &format!(
            "case \"$1\" in\n\
               bootout) echo 2 > '{0}/left'; exit 0 ;;\n\
               print)\n\
                 n=$(cat '{0}/left')\n\
                 if [ \"$n\" -gt 0 ]; then echo $((n - 1)) > '{0}/left'; printf 'still here\\n'; exit 0; fi\n\
                 exit 113 ;;\n\
             esac",
            dir.display(),
        ),
    );
    assert!(stop(answering(&delayed), &format!("gui/501/{LABEL}")).is_ok());
}

#[test]
fn a_bootout_that_does_not_answer_succeeds_when_the_follow_up_print_finds_the_job_gone() {
    let dir = crate::common::Scratch::new("service-bootout-no-answer-gone");
    let (launchctl, home) = stand_in(&dir);
    let _watcher = watch_live(&home);
    let copy = home
        .join(crate::store::STORE_FOLDER)
        .join(BIN)
        .join(PROGRAM);
    let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
    let no_sw = Switch::for_home(Some(&home));
    done(|| on_with(answering(&launchctl), Some(&home), &no_sw, |_| false));

    // bootout removes the loaded marker and then stops answering; the one follow-up print sees
    // NotLoaded and treats the job as gone.
    let calls = dir.join("calls");
    let fake = dir.join("launchctl-bootout-gone");
    write_stand_in(
        &fake,
        &format!(
            "printf '%s\\n' \"$1:$2\" >> '{1}'\n\
             case \"$1:$2\" in\n\
               print:*/*/*) [ -f '{0}/loaded' ] || exit 113 ;;\n\
               print:*) exit 0 ;;\n\
               bootout:*) rm -f '{0}/loaded'; kill -9 $$ ;;\n\
               enable:*) exit 0 ;;\n\
               bootstrap:*) cp \"$3\" '{0}/loaded' ;;\n\
             esac",
            dir.display(),
            calls.display(),
        ),
    );

    // `on` continues past the silent bootout, reloads the job, and succeeds.
    let m = done(|| on_with(answering(&fake), Some(&home), &no_sw, |_| false));
    assert!(m.installed && m.loaded && m.replaced);
    assert!(dir.join("loaded").is_file());
    // print domain, print job (loaded), bootout, print job (gone), enable, bootstrap, print job (loaded).
    let log = fs::read_to_string(&calls).unwrap();
    assert_eq!(log.lines().count(), 7, "{log}");

    // `off` continues past the silent bootout, removes plist and copy, and succeeds.
    let _ = fs::remove_file(&calls);
    let m = done(|| off_with(answering(&fake), Some(&home), &no_sw, |_| false));
    assert!(!m.installed && !m.loaded);
    assert!(!plist.exists() && !copy.exists() && !dir.join("loaded").exists());
    // print domain, print job (loaded), bootout, print job (gone).
    let log = fs::read_to_string(&calls).unwrap();
    assert_eq!(log.lines().count(), 4, "{log}");
}

#[test]
fn a_bootstrap_that_does_not_answer_succeeds_when_the_job_state_check_finds_it_loaded() {
    let dir = crate::common::Scratch::new("service-bootstrap-no-answer-loaded");
    let (_, home) = stand_in(&dir);
    let _watcher = watch_live(&home);
    let no_sw = Switch::for_home(Some(&home));

    // bootstrap loads the job and then stops answering; `on` goes straight to the job_state
    // check that already follows bootstrap, sees Loaded, and succeeds.
    let calls = dir.join("calls");
    let fake = dir.join("launchctl-bootstrap-loaded");
    write_stand_in(
        &fake,
        &format!(
            "printf '%s\\n' \"$1:$2\" >> '{1}'\n\
             case \"$1:$2\" in\n\
               print:*/*/*) [ -f '{0}/loaded' ] || exit 113 ;;\n\
               print:*) exit 0 ;;\n\
               enable:*) exit 0 ;;\n\
               bootstrap:*) cp \"$3\" '{0}/loaded'; kill -9 $$ ;;\n\
             esac",
            dir.display(),
            calls.display(),
        ),
    );

    let m = done(|| on_with(answering(&fake), Some(&home), &no_sw, |_| false));
    assert!(m.installed && m.loaded);
    assert!(dir.join("loaded").is_file());
    // print domain, print job (not loaded), enable, bootstrap, print job (once, loaded).
    let log = fs::read_to_string(&calls).unwrap();
    assert_eq!(log.lines().count(), 5, "{log}");
}

/// A short unique scratch folder under `/tmp` so Unix domain socket paths stay well under
/// macOS's 104-byte `sun_path` limit, removed by full path on drop.
fn short_scratch() -> crate::common::Scratch {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = PathBuf::from(format!("/tmp/imm-sw-{}-{n}", std::process::id()));
    let scratch = crate::common::Scratch::at(path);
    fs::create_dir_all(&scratch.0).unwrap();
    scratch
}

#[test]
fn switch_for_home_uses_system_root_only_without_test_home_and_never_touches_real_socket_with_it() {
    let real = Switch::for_home(None);
    assert_eq!(real.root, Path::new("/"));
    assert_eq!(
        real.socket,
        Path::new("/").join(crate::event_log::files::SWITCH_SOCKET)
    );
    assert!(
        real.socket.as_os_str().len() < 104,
        "socket path exceeds sun_path: {}",
        real.socket.display()
    );
    assert_eq!(real.timeout, SWITCH_TIMEOUT);
    assert!(SWITCH_TIMEOUT >= BOOTOUT_LIMIT * 2);

    let test_home = Path::new("/Users/example/test-home");
    let isolated = Switch::for_home(Some(test_home));
    assert_eq!(isolated.root, test_home);
    assert_eq!(
        isolated.socket,
        test_home.join(crate::event_log::files::SWITCH_SOCKET)
    );
    assert_ne!(isolated.socket, real.socket);
}

#[test]
fn off_and_on_talk_to_the_recording_switch_socket_for_every_outcome_and_timeout() {
    use std::os::unix::net::UnixListener;

    let run_reply =
        |verb: Verb, reply: Option<&'static [u8]>, delay: Duration| -> (v1::Recording, Vec<u8>) {
            let dir = short_scratch();
            let sock = dir.join("s");
            let listener = UnixListener::bind(&sock).unwrap();
            let handle = std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let mut got = [0u8; 8];
                let n = conn.read(&mut got).unwrap_or(0);
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                if let Some(bytes) = reply {
                    let _ = conn.write_all(bytes);
                }
                got[..n].to_vec()
            });
            let sw = Switch {
                root: dir.0.clone(),
                socket: sock,
                // Room for a loaded Mac when the handler answers at once; a slow one is past it.
                timeout: if delay.is_zero() {
                    Duration::from_secs(60)
                } else {
                    Duration::from_millis(200)
                },
            };
            let out = ask_switch(&sw, verb);
            let received = handle.join().unwrap();
            (out, received)
        };

    // One exchange for each verb: the request is its one byte, and the reply is read.
    for (verb, req, reply, want) in [
        (Verb::Off, b"0", b"stopped\n", v1::Recording::Stopped),
        (Verb::On, b"1", b"started\n", v1::Recording::Started),
    ] {
        let (got, received) = run_reply(verb, Some(reply), Duration::ZERO);
        assert_eq!(
            (got, received.as_slice()),
            (want, req.as_slice()),
            "{verb:?}"
        );
    }
    // A handler that goes away without a word: not known.
    let (got, _) = run_reply(Verb::Off, None, Duration::ZERO);
    assert_eq!(got, v1::Recording::NotKnown);

    // Slow handler that exceeds the read bound returns NotKnown.
    let (got, received) = run_reply(Verb::Off, Some(b"stopped\n"), Duration::from_millis(450));
    assert_eq!(got, v1::Recording::NotKnown);
    assert_eq!(received, b"0");

    // Absent socket with no collector -> NoCollector.
    let dir = short_scratch();
    let sw = Switch {
        root: dir.0.clone(),
        socket: dir.join("missing"),
        timeout: Duration::from_secs(1),
    };
    assert_eq!(ask_switch(&sw, Verb::Off), v1::Recording::NoCollector);
    assert_eq!(ask_switch(&sw, Verb::On), v1::Recording::NoCollector);

    // Absent socket with an older collector the person paused (the cleanup job's plist alone):
    // nothing records, and `on` leaves it paused.
    let tidy = dir.join(crate::event_log::files::TIDY_PLIST);
    fs::create_dir_all(tidy.parent().unwrap()).unwrap();
    fs::write(&tidy, "<plist/>").unwrap();
    assert_eq!(ask_switch(&sw, Verb::Off), v1::Recording::NothingRecording);
    assert_eq!(ask_switch(&sw, Verb::On), v1::Recording::LeftPaused);

    // Absent socket with an older collector's recording plist -> OlderCollector.
    let eslogger = dir.join(crate::event_log::files::PLIST);
    fs::write(&eslogger, "<plist/>").unwrap();
    assert_eq!(ask_switch(&sw, Verb::Off), v1::Recording::OlderCollector);
    assert_eq!(ask_switch(&sw, Verb::On), v1::Recording::OlderCollector);

    // Absent socket when the switch plist itself is installed: the request was not carried, and
    // what became of the recording is not known.
    let switch_plist = dir.join(crate::event_log::files::SWITCH_PLIST);
    fs::write(&switch_plist, "<plist/>").unwrap();
    assert_eq!(ask_switch(&sw, Verb::Off), v1::Recording::NotKnown);
    assert_eq!(ask_switch(&sw, Verb::On), v1::Recording::NotKnown);

    // Unsearchable parent folder -> NotPermitted.
    let locked_dir = dir.join("locked");
    fs::create_dir(&locked_dir).unwrap();
    let locked_sock = locked_dir.join("s");
    let _listener = UnixListener::bind(&locked_sock).unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let sw_denied = Switch {
        root: dir.0.clone(),
        socket: locked_sock,
        timeout: Duration::from_secs(1),
    };
    let denied_off = ask_switch(&sw_denied, Verb::Off);
    let denied_on = ask_switch(&sw_denied, Verb::On);
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(denied_off, v1::Recording::NotPermitted);
    assert_eq!(denied_on, v1::Recording::NotPermitted);

    // Stale socket with no listener (ECONNREFUSED) -> NotKnown.
    let stale_sock = dir.join("stale");
    {
        let _l = UnixListener::bind(&stale_sock).unwrap();
    }
    let sw_stale = Switch {
        root: dir.0.clone(),
        socket: stale_sock,
        timeout: Duration::from_secs(1),
    };
    assert_eq!(ask_switch(&sw_stale, Verb::Off), v1::Recording::NotKnown);
}

#[test]
fn an_absent_socket_for_the_single_daemon_means_the_switch_did_not_answer() {
    use crate::event_log::files::{COLLECTOR_PLIST, TIDY_PLIST};
    let dir = crate::common::Scratch::new("collector-switch");
    let collector = dir.join(COLLECTOR_PLIST);
    fs::create_dir_all(collector.parent().unwrap()).unwrap();
    fs::write(collector, "<plist/>").unwrap();
    let sw = Switch::for_home(Some(&dir));
    assert_eq!(ask_switch(&sw, Verb::Off), v1::Recording::NotKnown);
    assert_eq!(ask_switch(&sw, Verb::On), v1::Recording::NotKnown);
    fs::write(dir.join(TIDY_PLIST), "<plist/>").unwrap();
    assert_eq!(ask_switch(&sw, Verb::On), v1::Recording::LeftPaused);
}

#[test]
fn each_reply_word_of_the_recording_switch_reads_as_its_outcome_and_any_other_as_not_known() {
    use v1::Recording::*;
    for (verb, reply, want) in [
        (Verb::Off, &b"stopped\n"[..], Stopped),
        (Verb::Off, b"not_recording\n", NothingRecording),
        (Verb::On, b"started\n", Started),
        (Verb::On, b"left_paused\n", LeftPaused),
        (Verb::On, b"already_recording\n", AlreadyRecording),
        (Verb::Off, b"no_collector\n", NoCollector),
        (Verb::On, b"busy\n", Busy),
        (Verb::Off, b"failed\n", Failed),
        // A word for the other verb, a word the handler never writes, and none.
        (Verb::Off, b"started\n", NotKnown),
        (Verb::On, b"stopped\n", NotKnown),
        (Verb::Off, b"nonsense\n", NotKnown),
        (Verb::On, b"", NotKnown),
    ] {
        assert_eq!(recording_of(verb, reply), want, "{verb:?} {reply:?}");
    }
}

#[test]
fn a_recording_on_started_is_stopped_again_when_the_watcher_cannot_be_loaded() {
    use std::os::unix::net::UnixListener;

    let dir = crate::common::Scratch::new("service-on-fail-no-switch");
    let (_, home) = stand_in(&dir);
    let sock_dir = short_scratch();
    let sock = sock_dir.join("s");
    let listener = UnixListener::bind(&sock).unwrap();
    let switch = std::thread::spawn(move || {
        [&b"started\n"[..], b"stopped\n"].map(|reply| {
            let (mut conn, _) = listener.accept().unwrap();
            let mut asked = [0u8; 1];
            conn.read_exact(&mut asked).unwrap();
            conn.write_all(reply).unwrap();
            asked[0]
        })
    });

    let fail_boot = dir.join("launchctl-fail-boot");
    write_stand_in(
        &fail_boot,
        "case \"$1:$2\" in print:*/*/*) exit 113 ;; print:*) exit 0 ;; enable:*) exit 0 ;; bootstrap:*) exit 1 ;; esac",
    );
    let sw = Switch {
        root: sock_dir.0.clone(),
        socket: sock,
        timeout: Duration::from_secs(60),
    };
    let err = refused(|| on_with(answering(&fail_boot), Some(&home), &sw, |_| false));
    assert_eq!(err.code, "not_loaded");
    assert_eq!(&switch.join().unwrap(), b"10");
}

#[test]
fn the_watcher_never_runs_while_the_recording_is_switched_and_off_then_records_and_reports_it() {
    use std::os::unix::net::UnixListener;

    let dir = crate::common::Scratch::new("service-off-order");
    let (launchctl, home) = stand_in(&dir);
    let _watcher = watch_live(&home);
    let sock_dir = short_scratch();
    let sock = sock_dir.join("s");
    let listener = UnixListener::bind(&sock).unwrap();
    let sw = Switch {
        root: sock_dir.0.clone(),
        socket: sock,
        // Room for a loaded Mac: each call ends as soon as the stand-in answers.
        timeout: Duration::from_secs(60),
    };
    // The switch, answering one request with `reply` once `seen` has looked at what was asked
    // and at the Mac at that moment.
    type Seen = Box<dyn FnOnce(&[u8]) + Send>;
    let answer = |reply: &'static [u8], seen: Seen| {
        let l = listener.try_clone().unwrap();
        std::thread::spawn(move || {
            let (mut conn, _) = l.accept().unwrap();
            let mut b = [0u8; 4];
            let n = conn.read(&mut b).unwrap_or(0);
            seen(&b[..n]);
            conn.write_all(reply).unwrap();
        })
    };
    let turned_off = |store: &Path| -> i64 {
        rusqlite::Connection::open(store)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM journal WHERE entry = 'turned_off'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };

    // The switch is asked before the watcher is loaded, so the watcher's first reading finds the
    // collector's launch daemons where they were.
    let loaded_marker = dir.join("loaded");
    let on = {
        let loaded_marker = loaded_marker.clone();
        answer(
            b"started\n",
            Box::new(move |asked| {
                assert_eq!(asked, b"1");
                assert!(!loaded_marker.exists());
            }),
        )
    };
    let on_msg = done(|| on_with(answering(&launchctl), Some(&home), &sw, |_| false));
    on.join().unwrap();
    assert_eq!(on_msg.recording, Some(v1::Recording::Started as i32));
    assert!(loaded_marker.exists());

    // When the switch is asked, the watcher is unloaded and its property list removed, and
    // `turned_off` is not yet in the journal; it is once the switch answered.
    let plist_path = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
    let store_path = home
        .join(crate::store::STORE_FOLDER)
        .join(crate::store::STORE_FILE);
    let off = {
        let (loaded_marker, plist_path, store_path) = (
            loaded_marker.clone(),
            plist_path.clone(),
            store_path.clone(),
        );
        answer(
            b"stopped\n",
            Box::new(move |asked| {
                assert_eq!(asked, b"0");
                assert!(!loaded_marker.exists() && !plist_path.exists());
                assert_eq!(turned_off(&store_path), 0);
            }),
        )
    };
    let off_msg = done(|| off_with(answering(&launchctl), Some(&home), &sw, |_| false));
    off.join().unwrap();
    assert_eq!(off_msg.recording, Some(v1::Recording::Stopped as i32));
    assert_eq!(turned_off(&store_path), 1);

    // A failure removing the installed copy still reports the recording outcome and
    // records the stop. A retry removes the copy without recording a second stop.
    // Date the synthetic starts earlier than the stops to check journal sequence order.
    let note_started = || {
        let mut conn = rusqlite::Connection::open(&store_path).unwrap();
        let tx = conn.transaction().unwrap();
        let inserted = note_on(&tx, 0).unwrap();
        tx.commit().unwrap();
        inserted
    };
    let history = || {
        let conn = rusqlite::Connection::open(&store_path).unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT entry FROM journal
                 WHERE run_id = ?1 AND entry IN ('turned_on', 'turned_off') ORDER BY seq",
            )
            .unwrap();
        stmt.query_map([JOURNAL_RUN], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let on = answer(b"started\n", Box::new(|_| {}));
    done(|| on_with(answering(&launchctl), Some(&home), &sw, |_| false));
    on.join().unwrap();
    assert_eq!(note_started(), 1);
    // launchd already unloaded the job. Its property list still establishes a stop.
    fs::remove_file(&loaded_marker).unwrap();
    let bin = home.join(crate::store::STORE_FOLDER).join(BIN);
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o500)).unwrap();
    let off = answer(b"stopped\n", Box::new(|_| {}));
    let err = refused(|| off_with(answering(&launchctl), Some(&home), &sw, |_| false));
    off.join().unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(err.code, "not_removed");
    // The failure has no field for it, so its message carries the clause.
    assert!(
        err.message
            .contains(off_recording_summary(v1::Recording::Stopped)),
        "{}",
        err.message
    );
    assert!(!loaded_marker.exists() && !plist_path.exists());
    assert!(bin.join(PROGRAM).is_file());
    assert_eq!(history(), ["turned_off", "turned_on", "turned_off"]);

    let off = answer(b"not_recording\n", Box::new(|_| {}));
    let retry = done(|| off_with(answering(&launchctl), Some(&home), &sw, |_| false));
    off.join().unwrap();
    assert!(!retry.installed && !retry.loaded && !bin.join(PROGRAM).exists());
    assert_eq!(history(), ["turned_off", "turned_on", "turned_off"]);

    let on = answer(b"started\n", Box::new(|_| {}));
    done(|| on_with(answering(&launchctl), Some(&home), &sw, |_| false));
    on.join().unwrap();
    assert_eq!(note_started(), 1);
    assert_eq!(
        history(),
        ["turned_off", "turned_on", "turned_off", "turned_on"]
    );

    // A busy store and a failed removal must both be reported. Once only the copy
    // remains, a retry has no evidence of a stop to date.
    let held = crate::store::lock_run(&store_path).unwrap().unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o500)).unwrap();
    let off = answer(b"stopped\n", Box::new(|_| {}));
    let err = refused(|| off_with(answering(&launchctl), Some(&home), &sw, |_| false));
    off.join().unwrap();
    crate::common::release(held);
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(err.code, "not_removed");
    assert!(
        err.detail
            .lines()
            .any(|field| field == v1::NotRecorded::Busy.as_str_name())
    );
    assert_eq!(turned_off(&store_path), 2);
}
