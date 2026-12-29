use super::{Record, STREAM_CAP, Stop, archive_sha, each_record, normalized, parse, stream};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A folder of its own for one test, removed after it.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("immunity-osv-{tag}-{}", std::process::id()));
        crate::common::remove(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        crate::common::remove(&self.0);
    }
}

#[test]
fn a_feed_read_after_the_clock_was_set_back_is_not_fetched_again_before_its_interval() {
    // The latest good reading is the one read last, by the store's order. A reading
    // dated ahead from before the clock was set back is the largest time, and taking it
    // would fetch the large archives at every check until the clock passed it.
    let dir = Dir::new("set-back");
    let mut conn = crate::store::open_or_make(&dir.0.join("store.db")).unwrap();
    let feed = super::FEEDS.iter().find(|f| f.every > 0).unwrap();
    let now = 1_800_000_000;
    let tx = conn.transaction().unwrap();
    let good = super::Reading {
        outcome: "read",
        ..Default::default()
    };
    super::put_reading(&tx, feed.source, "run-1", now + 86_400, &good).unwrap();
    super::put_reading(&tx, feed.source, "run-2", now - 60, &good).unwrap();
    tx.commit().unwrap();
    let curl = dir.0.join("no-curl");
    let got = super::get(Some(&conn), feed, None, &curl, &dir.0, now).unwrap();
    assert!(matches!(got, super::Got::NotDue));
}

/// A public record from the test fixtures, as OSV serves it.
fn record(ecosystem: &str, id: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/osv")
        .join(ecosystem)
        .join(format!("{id}.json"));
    std::fs::read(path).unwrap()
}

/// What `immunity status` reads of a running check's stage: each stage as it is noted, with
/// when it began, a stage after a longer one with nothing of the longer left over, and from
/// a file that anything may have written, only what the core writes and nothing else.
#[test]
fn a_check_stage_is_read_back_as_noted_and_nothing_else_in_its_file_is_taken() {
    use crate::contract::v1::CheckStage as C;
    let dir = Dir::new("stage");
    std::fs::create_dir_all(dir.0.join(super::FOLDER)).unwrap();
    let mut check = super::lock_check(&dir.0, "7").unwrap();
    let read = |u| super::check_stage(&dir.0, "7", u);
    assert_eq!(read(false), None);
    let stages = [
        C::Downloading,
        C::Packages,
        C::Projects,
        C::Lockfiles,
        C::Places,
    ];
    for (i, s) in stages.into_iter().enumerate() {
        let at = 1_800_000_000 + i as i64;
        check.stage(s, at);
        assert_eq!((read(false), read(true)), (Some((s, at)), None));
    }
    check.release_for_test();
    assert_eq!(read(true), Some((C::Places, 1_800_000_004)));
    let file = dir.0.join(super::FOLDER).join("check-7.lock");
    for text in [
        &b"1800000000\nCHECK_STAGE_UNSPECIFIED"[..],
        b"1800000000\nCHECK_STAGE_STOPPED",
        b"1800000000\nCHECK_STAGE_EVENTS\n",
        b"1800000000\ncheck_stage_events",
        b"soon\nCHECK_STAGE_EVENTS",
        b"1800000000 CHECK_STAGE_EVENTS",
        b"1800000000\nCHECK_STAGE_\xffVENTS",
    ] {
        std::fs::write(&file, text).unwrap();
        assert_eq!(read(true), None);
    }
    // A file with no end is read no further than the longest text the core writes.
    let _ = std::fs::remove_file(&file);
    std::os::unix::fs::symlink("/dev/zero", &file).unwrap();
    assert_eq!(read(true), None);
    let _ = std::fs::remove_file(&file);
    std::fs::create_dir(&file).unwrap();
    assert_eq!(read(true), None);
}

const NPM: [&str; 4] = [
    "GHSA-2275-rpf5-xv8h",
    "GHSA-f29h-pxvx-f335",
    "MAL-2021-1",
    "MAL-2025-47141",
];

/// What an entry of a test archive is.
enum Entry {
    Text(Vec<u8>),
    Link(&'static str),
}

/// A zip archive made by bsdtar, with these entries in this order, names as given.
fn zip(dir: &Path, name: &str, entries: Vec<(&str, Entry)>) -> PathBuf {
    let mut cmd = Command::new("/usr/bin/bsdtar");
    cmd.args(["-c", "--format", "zip"]);
    let mut files = Vec::new();
    for (i, (entry_name, entry)) in entries.into_iter().enumerate() {
        let folder = dir.join(format!("{name}-src/{i}"));
        std::fs::create_dir_all(&folder).unwrap();
        let file = format!("e{i}");
        match entry {
            Entry::Text(bytes) => std::fs::write(folder.join(&file), bytes).unwrap(),
            Entry::Link(target) => std::os::unix::fs::symlink(target, folder.join(&file)).unwrap(),
        }
        cmd.arg("-s").arg(format!("|^{file}$|{entry_name}|"));
        files.push((folder, file));
    }
    let out = dir.join(name);
    cmd.arg("-f").arg(&out);
    for (folder, file) in files {
        cmd.arg("-C").arg(folder).arg(file);
    }
    assert!(cmd.status().unwrap().success());
    out
}

/// A hostile archive: what it is, the entries added to good ones, and the reason it fails.
type Case<'a> = (&'a str, Vec<(&'a str, Entry)>, &'a str);

/// The four npm records, each under its own name, and these entries after them.
fn npm_zip(dir: &Path, name: &str, more: Vec<(&str, Entry)>) -> PathBuf {
    let names: Vec<String> = NPM.iter().map(|id| format!("{id}.json")).collect();
    let mut entries: Vec<(&str, Entry)> = names
        .iter()
        .zip(NPM)
        .map(|(n, id)| (n.as_str(), Entry::Text(record("npm", id))))
        .collect();
    entries.extend(more);
    zip(dir, name, entries)
}

/// The ids read, in order, or why the reading failed.
fn read(archive: &Path, stream_cap: u64, record_cap: usize) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    let n = each_record(archive, stream_cap, record_cap, |_, r| {
        ids.push(r.id);
        Ok(())
    })
    .map_err(|stop| match stop {
        Stop::Feed(reason) => reason,
        Stop::Store(e) => panic!("{e}"),
    })?;
    assert_eq!(n, ids.len());
    Ok(ids)
}

#[test]
fn an_archive_whose_entries_are_not_its_records_one_for_one_fails_the_whole_reading() {
    // A reading that took a record twice, lost one or took one under another's name
    // would mark records gone or keep a false one; any of these fails the reading, and
    // the data read before stays in force.
    let dir = Dir::new("entries");
    let good = npm_zip(&dir.0, "good.zip", vec![]);
    assert_eq!(read(&good, STREAM_CAP, super::RECORD_CAP).unwrap(), NPM);
    let mal = || Entry::Text(record("npm", "MAL-2021-1"));
    let cases: Vec<Case> = vec![
        (
            "added",
            vec![(
                "GHSA-0000-0000-0000.json",
                Entry::Text(record("npm", "GHSA-2299-ghjr-6vjp")),
            )],
            "record GHSA-2299-ghjr-6vjp is not the record its entry names",
        ),
        (
            "copied under another name",
            vec![("GHSA-0000-0000-0000.json", mal())],
            "record MAL-2021-1 is in the archive more than once",
        ),
        (
            "missing",
            vec![("GHSA-0000-0000-0000.json", Entry::Text(Vec::new()))],
            "1 of the archive's 5 entries hold no record",
        ),
        (
            "doubled",
            vec![("MAL-2021-1.json", mal())],
            "the archive holds MAL-2021-1.json more than once",
        ),
        (
            "not a record",
            vec![("README.txt", Entry::Text(b"hello".to_vec()))],
            "an entry of the archive is not a record: README.txt",
        ),
        (
            "up a folder",
            vec![("../GHSA-0000-0000-0000.json", mal())],
            "an entry of the archive is not a record: ../GHSA-0000-0000-0000.json",
        ),
        (
            "in a folder",
            vec![("x/GHSA-0000-0000-0000.json", mal())],
            "an entry of the archive is not a record: x/GHSA-0000-0000-0000.json",
        ),
        (
            "a link",
            vec![("GHSA-0000-0000-0000.json", Entry::Link("/etc/hosts"))],
            "1 of the archive's 5 entries hold no record",
        ),
    ];
    for (case, more, reason) in cases {
        let archive = npm_zip(&dir.0, &format!("{case}.zip"), more);
        assert_eq!(
            read(&archive, STREAM_CAP, super::RECORD_CAP),
            Err(reason.to_string()),
            "{case}"
        );
    }
    // One entry that holds two records, the second under no name of its own.
    let mut merged = record("npm", "MAL-2021-1");
    merged.extend(record("npm", "GHSA-2275-rpf5-xv8h"));
    let archive = zip(
        &dir.0,
        "merged.zip",
        vec![("MAL-2021-1.json", Entry::Text(merged))],
    );
    assert_eq!(
        read(&archive, STREAM_CAP, super::RECORD_CAP),
        Err("record GHSA-2275-rpf5-xv8h is not the record its entry names".to_string())
    );
    // A truncated archive, and a file that is not one.
    let bytes = std::fs::read(&good).unwrap();
    let cut = dir.0.join("cut.zip");
    std::fs::write(&cut, &bytes[..bytes.len() / 2]).unwrap();
    let said = read(&cut, STREAM_CAP, super::RECORD_CAP).unwrap_err();
    assert!(said.starts_with("bsdtar"), "{said}");
    let html = dir.0.join("page.zip");
    std::fs::write(&html, "<html>Service unavailable</html>").unwrap();
    assert_eq!(
        archive_sha(&html, 1024).err().as_deref(),
        Some("not a zip archive")
    );
}

#[test]
fn an_archive_or_its_records_over_their_caps_are_not_read() {
    // The archive comes from the network: however it arrives, it is not read past what
    // the real one could be, and no record is held in memory past its cap.
    let dir = Dir::new("caps");
    let good = npm_zip(&dir.0, "good.zip", vec![]);
    let size = std::fs::metadata(&good).unwrap().len();
    // Hashed in pieces, the archive's hash is the hash of its whole bytes.
    let whole = crate::sha256::hex(&std::fs::read(&good).unwrap());
    assert_eq!(archive_sha(&good, size), Ok(whole));
    // So is the hash of one larger than a piece, as npm's is.
    let mut bytes = b"PK\x03\x04".to_vec();
    bytes.extend((0..3 * 1024 * 1024 + 7).map(|i: u32| (i % 251) as u8));
    let large = dir.0.join("large.zip");
    std::fs::write(&large, &bytes).unwrap();
    assert_eq!(
        archive_sha(&large, bytes.len() as u64),
        Ok(crate::sha256::hex(&bytes))
    );
    assert_eq!(
        archive_sha(&good, size - 1).err(),
        Some(format!(
            "the archive is larger than the cap of {} bytes",
            size - 1
        ))
    );
    let total: usize = NPM.iter().map(|id| record("npm", id).len()).sum();
    let largest = NPM.iter().map(|id| record("npm", id).len()).max().unwrap();
    assert_eq!(read(&good, total as u64, largest).unwrap().len(), 4);
    assert_eq!(
        read(&good, total as u64 - 1, largest),
        Err(format!(
            "the unpacked records are larger than the cap of {} bytes",
            total - 1
        ))
    );
    assert_eq!(
        read(&good, total as u64, largest - 1),
        Err(format!(
            "a record is larger than the cap of {} bytes",
            largest - 1
        ))
    );
    use super::{Duration, Failed as F, Stream::Stdout, bsdtar_failed as bf};
    let to = |h| F::TimedOut {
        limit: Duration::from_secs(30),
        output_held_open: h,
    };
    assert!(bf(to(false)).contains("30 seconds") && bf(to(true)).contains("held open"));
    assert!(
        bf(F::Over {
            stream: Stdout,
            cap: 8
        })
        .contains("8 bytes")
    );
    assert!(bf(F::Signaled(9)).contains("signal 9"));
}

#[test]
fn what_this_mac_failed_to_unpack_is_never_told_as_what_the_server_sent() {
    use super::{Failed as F, Stream, bsdtar_failed, finished, not_read, threats};
    use std::os::unix::process::ExitStatusExt;
    let gone = || std::io::Error::from_raw_os_error(libc::EAGAIN);
    let late = |output_held_open| F::TimedOut {
        limit: super::UNPACK_WAIT,
        output_held_open,
    };
    let exit = std::process::ExitStatus::from_raw(1 << 8);
    let here = [
        bsdtar_failed(F::Start(gone())),
        bsdtar_failed(F::Io(gone())),
        bsdtar_failed(F::Signaled(9)),
        bsdtar_failed(late(false)),
        bsdtar_failed(late(true)),
        finished(exit, b"").unwrap_err(),
        not_read(&gone()),
    ];
    for reason in here {
        assert_eq!(threats::why(&reason), threats::NOT_UNPACKED, "{reason}");
    }
    // What is wrong with the archive itself still is what came back.
    let dir = Dir::new("unpack-whose");
    let good = npm_zip(&dir.0, "good.zip", vec![]);
    let bytes = std::fs::read(&good).unwrap();
    let cut = dir.0.join("cut.zip");
    std::fs::write(&cut, &bytes[..bytes.len() / 2]).unwrap();
    let there = [
        read(&cut, STREAM_CAP, super::RECORD_CAP).unwrap_err(),
        bsdtar_failed(F::Over {
            stream: Stream::Stdout,
            cap: 8,
        }),
    ];
    for reason in there {
        assert_eq!(threats::why(&reason), threats::NOT_DATA, "{reason}");
    }
}

#[test]
fn a_feeds_folder_that_cannot_be_read_is_never_told_as_what_the_server_sent() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("feeds-shut");
    let feeds = dir.0.join(super::FOLDER);
    std::fs::create_dir_all(&feeds).unwrap();
    let mode = |m| std::fs::set_permissions(&feeds, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o300);
    // The folder is read before curl would start, so none is needed.
    let curl = dir.0.join("no-curl");
    let got = super::get(None, &super::FEEDS[0], None, &curl, &dir.0, 1_800_000_000);
    mode(0o700);
    let Ok(super::Got::Failed(reason)) = got else {
        panic!("the folder could be read");
    };
    assert!(reason.starts_with("cannot update "), "{reason}");
    assert_ne!(super::threats::why(&reason), super::threats::NOT_DATA);
}

#[test]
fn a_listing_that_goes_on_arriving_is_read_whole_however_long_it_takes() {
    use std::time::Duration;
    let dir = Dir::new("slow-listing");
    let more: Vec<String> = (0..40).map(|n| format!("more-{n}.json")).collect();
    let more = more.iter().map(|n| (n.as_str(), Entry::Text(Vec::new())));
    let good = npm_zip(&dir.0, "good.zip", more.collect());
    let bsdtar = |name: &str, each: &str| {
        let slow = dir.0.join(name);
        // The real command's own answer, slowed.
        let script =
            format!("/usr/bin/bsdtar \"$@\" | while read -r l; do {each}; echo \"$l\"; done");
        crate::common::script(&slow, &script)
            .to_str()
            .unwrap()
            .to_string()
    };
    // Each line comes in a small part of the wait, and all of them in more than the wait.
    let wait = Duration::from_secs(5);
    let begun = std::time::Instant::now();
    let all = super::listing(&bsdtar("slow", "/bin/sleep 0.15"), &good, wait).unwrap();
    assert!(begun.elapsed() > wait);
    assert_eq!(all.split(|b| *b == b'\n').count(), NPM.len() + 41);
    // One that gives nothing is stopped, and told as this Mac's.
    let stuck = bsdtar("stuck", "/bin/sleep 60");
    let reason = super::listing(&stuck, &good, Duration::from_millis(200)).unwrap_err();
    assert_eq!(super::threats::why(&reason), super::threats::NOT_UNPACKED);
}

#[test]
fn the_kept_archive_of_a_failed_reading_stays_until_a_reading_that_succeeded_is_committed() {
    // A check cut short before its commit leaves the store naming the archive.
    let dir = Dir::new("failed-kept");
    let feed = &super::FEEDS[1];
    let kept = dir.0.join(super::kept_failed(feed));
    std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
    std::fs::write(&kept, b"what failed").unwrap();
    let good = npm_zip(&dir.0, "good.zip", vec![]);
    let mut conn = crate::store::open_or_make(&dir.0.join("store.db")).unwrap();
    let read = |tx: &rusqlite::Transaction, got| {
        super::record(
            tx,
            "r1",
            1_800_000_000,
            &dir.0,
            feed,
            got,
            #[cfg(debug_assertions)]
            None,
        )
        .unwrap()
    };
    let archive = || super::Got::Archive {
        path: good.clone(),
        etag: None,
        downloaded_at: None,
        prepared: None,
    };
    let tx = conn.transaction().unwrap();
    read(&tx, super::Got::Failed("invented".to_string()));
    tx.commit().unwrap();
    super::let_go_failed(&conn, &dir.0);
    let tx = conn.transaction().unwrap();
    read(&tx, archive());
    drop(tx);
    assert!(kept.exists());
    let tx = conn.transaction().unwrap();
    read(&tx, archive());
    tx.commit().unwrap();
    super::let_go_failed(&conn, &dir.0);
    assert!(!kept.exists());
}

/// A reader that gives at most a few bytes at a time, as a pipe may.
struct Trickle<'a>(&'a [u8]);

impl std::io::Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(7).min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[test]
fn records_written_one_after_another_are_read_one_each_with_their_own_text() {
    // The SHA-256 kept for each record is of exactly its text, wherever the pipe cut it,
    // and whitespace between records belongs to none of them.
    let records: Vec<Vec<u8>> = NPM.iter().map(|id| record("npm", id)).collect();
    let mut text = records.concat();
    text.extend(b"\n ");
    let mut seen = Vec::new();
    stream(
        Trickle(&text),
        STREAM_CAP,
        super::RECORD_CAP,
        |bytes, value| {
            seen.push((bytes.to_vec(), value["id"].as_str().unwrap().to_string()));
            Ok(())
        },
    )
    .map_err(|_| "failed")
    .unwrap();
    assert_eq!(
        seen.iter().map(|(_, id)| id.as_str()).collect::<Vec<_>>(),
        NPM
    );
    assert_eq!(
        seen.into_iter().map(|(b, _)| b).collect::<Vec<_>>(),
        records
    );
    // A stream that ends inside a record is not a record fewer.
    let cut = &text[..text.len() - 40];
    let stopped = stream(Trickle(cut), STREAM_CAP, super::RECORD_CAP, |_, _| Ok(()));
    assert!(matches!(stopped, Err(Stop::Feed(r)) if r.starts_with("a record is not JSON")));
}

fn with(mut v: Value, path: &[&str], value: Value) -> Value {
    let (last, head) = path.split_last().unwrap();
    let mut at = &mut v;
    for key in head {
        at = match key.parse::<usize>() {
            Ok(i) => &mut at[i],
            Err(_) => &mut at[*key],
        };
    }
    match last.parse::<usize>() {
        Ok(i) => at[i] = value,
        Err(_) => at[*last] = value,
    }
    v
}

fn reason(v: &Value) -> String {
    parse(v).err().unwrap_or_else(|| "parsed".to_string())
}

#[test]
fn a_record_out_of_shape_is_refused_by_name_and_unknown_fields_are_ignored() {
    // A field the program keeps that is not in its shape fails the whole reading, so no
    // record is half read; a field it does not keep is never a reason to fail.
    let v: Value = serde_json::from_slice(&record("npm", "GHSA-2275-rpf5-xv8h")).unwrap();
    let r = parse(&with(v.clone(), &["anything_new"], json!({"x": [1]}))).unwrap();
    assert_eq!(r.id, "GHSA-2275-rpf5-xv8h");
    assert_eq!(r.modified, "2023-11-08T04:08:51.701195Z");
    assert_eq!(r.aliases, ["CVE-2022-25906"]);
    assert_eq!(r.label.as_deref(), Some("HIGH"));
    assert_eq!(r.cwe_ids, ["CWE-20", "CWE-78"]);
    assert_eq!(
        r.severity,
        [(
            "CVSS_V3".to_string(),
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H".to_string()
        )]
    );
    let a = &r.affected[0];
    assert_eq!((a.ecosystem.as_str(), a.name.as_str()), ("npm", "is-http2"));
    assert_eq!(
        a.ranges[0].events,
        [
            ("introduced", "0".to_string()),
            ("last_affected", "1.2.0".to_string())
        ]
    );
    let out = |key: &str| format!("record GHSA-2275-rpf5-xv8h is out of shape: {key}");
    let cases = [
        (
            with(v.clone(), &["modified"], json!(20231108)),
            out("modified"),
        ),
        (with(v.clone(), &["modified"], Value::Null), out("modified")),
        (
            with(v.clone(), &["modified"], json!("2023-11-08 04:08:51")),
            out("modified"),
        ),
        (
            with(v.clone(), &["modified"], json!("2023-11-08T04:08:51+00:00")),
            out("modified"),
        ),
        (
            with(v.clone(), &["modified"], json!("2023-11-08T04:08:51.Z")),
            out("modified"),
        ),
        (
            with(v.clone(), &["withdrawn"], json!("yesterday")),
            out("withdrawn"),
        ),
        (with(v.clone(), &["summary"], json!(["a"])), out("summary")),
        (
            with(v.clone(), &["aliases"], json!("CVE-2022-25906")),
            out("aliases"),
        ),
        (with(v.clone(), &["aliases", "0"], json!(1)), out("aliases")),
        (
            with(v.clone(), &["severity", "0", "score"], json!(7.8)),
            out("score"),
        ),
        (
            with(v.clone(), &["database_specific"], json!("HIGH")),
            out("database_specific"),
        ),
        (
            with(
                v.clone(),
                &["database_specific", "cwe_ids"],
                json!("CWE-20"),
            ),
            out("cwe_ids"),
        ),
        (
            with(v.clone(), &["affected", "0"], json!("is-http2")),
            out("affected"),
        ),
        (
            with(v.clone(), &["affected", "0", "package", "name"], json!("")),
            out("package"),
        ),
        (
            with(
                v.clone(),
                &["affected", "0", "package", "ecosystem"],
                json!(1),
            ),
            out("ecosystem"),
        ),
        (
            with(
                v.clone(),
                &["affected", "0", "ranges", "0", "type"],
                Value::Null,
            ),
            out("ranges"),
        ),
        (
            with(
                v.clone(),
                &["affected", "0", "ranges", "0", "events", "1"],
                json!({"fixed": "1", "last_affected": "1"}),
            ),
            out("events"),
        ),
        (
            with(
                v.clone(),
                &["affected", "0", "ranges", "0", "events", "1"],
                json!({"until": "1"}),
            ),
            out("events"),
        ),
        (
            with(
                v.clone(),
                &["affected", "0", "ranges", "0", "events", "1"],
                json!({"fixed": 1}),
            ),
            out("events"),
        ),
        (
            with(v.clone(), &["affected", "0", "versions"], json!(["1.0", 2])),
            out("versions"),
        ),
        (
            with(v.clone(), &["id"], json!("GHSA/../x")),
            "a record has no valid id".to_string(),
        ),
        (
            with(v.clone(), &["id"], json!("")),
            "a record has no valid id".to_string(),
        ),
        (
            json!(["GHSA-2275-rpf5-xv8h"]),
            "a record is not a JSON object".to_string(),
        ),
    ];
    for (value, said) in cases {
        assert_eq!(reason(&value), said);
    }
    // Null is absent, and a record may name no package in an affected entry.
    let r = parse(&with(v.clone(), &["summary"], Value::Null)).unwrap();
    assert_eq!(r.summary, None);
    let r = parse(&with(v, &["affected", "0", "package"], Value::Null)).unwrap();
    assert!(r.affected.is_empty());
}

fn kind(ecosystem: &str, id: &str) -> &'static str {
    let v: Value = serde_json::from_slice(&record(ecosystem, id)).unwrap();
    let r: Record = parse(&v).unwrap();
    r.kind()
}

#[test]
fn malicious_means_a_mal_id_or_cwe_506_and_rustsec_informational_is_told_apart() {
    // A malicious-package record is what makes a match urgent; GitHub reports malware
    // under its own ids with CWE-506, as for eslint-config-prettier.
    assert_eq!(kind("npm", "MAL-2021-1"), "malicious");
    assert_eq!(kind("npm", "GHSA-f29h-pxvx-f335"), "malicious");
    assert_eq!(kind("crates.io", "RUSTSEC-2016-0004"), "informational");
    assert_eq!(kind("npm", "GHSA-2275-rpf5-xv8h"), "vulnerability");
    assert_eq!(kind("npm", "GHSA-257q-pv89-v3xv"), "vulnerability");
}

#[test]
fn a_crates_io_name_is_compared_as_cargo_compares_it_and_an_npm_name_exactly() {
    // Cargo takes `Foo_Bar` and `foo-bar` for one crate; npm's names are exact.
    assert_eq!(normalized("crates.io", "Foo_Bar"), "foo-bar");
    assert_eq!(normalized("npm", "Foo_Bar"), "Foo_Bar");
}

#[test]
fn prepared_feeds_over_the_byte_bound_fall_back_and_give_the_same_result() {
    let dir = Dir::new("prepare-bound");
    let crates_v1 = zip(
        &dir.0,
        "crates-v1.zip",
        vec![(
            "RUSTSEC-2016-0004.json",
            Entry::Text(record("crates.io", "RUSTSEC-2016-0004")),
        )],
    );
    let crates_v2 = zip(
        &dir.0,
        "crates-v2.zip",
        vec![
            (
                "RUSTSEC-2016-0004.json",
                Entry::Text(record("crates.io", "RUSTSEC-2016-0004")),
            ),
            (
                "GHSA-j7hp-h8jx-5ppr.json",
                Entry::Text(record("crates.io", "GHSA-j7hp-h8jx-5ppr")),
            ),
        ],
    );
    let npm_v1 = zip(
        &dir.0,
        "npm-v1.zip",
        vec![("MAL-2021-1.json", Entry::Text(record("npm", "MAL-2021-1")))],
    );
    let npm_v2 = npm_zip(&dir.0, "npm-v2.zip", vec![]);

    // What a delta counts: the text of each record kept and each gone id.
    let crate_delta_bytes = record("crates.io", "GHSA-j7hp-h8jx-5ppr").len();
    let npm_new = || NPM.iter().filter(|id| **id != "MAL-2021-1");
    let npm_delta_bytes: usize = npm_new().map(|id| record("npm", id).len()).sum();
    let npm_gone_bytes: usize = npm_new().map(|id| id.len()).sum();
    let downloaded = |path: PathBuf| super::Got::Archive {
        path,
        etag: None,
        downloaded_at: Some(1_800_000_100),
        prepared: None,
    };
    let is_prepared = |got: &super::Got| {
        matches!(
            got,
            super::Got::Archive {
                prepared: Some(_),
                ..
            }
        )
    };

    let seed = |tag: &str| -> (PathBuf, PathBuf) {
        let home = dir.0.join(tag);
        std::fs::create_dir_all(home.join(super::FOLDER)).unwrap();
        let store = home.join("store.db");
        let mut conn = crate::store::open_or_make(&store).unwrap();
        let tx = conn.transaction().unwrap();
        super::record(
            &tx,
            "r1",
            1_800_000_000,
            &home,
            &super::FEEDS[0],
            super::Got::Archive {
                path: crates_v1.clone(),
                etag: Some("c1".into()),
                downloaded_at: None,
                prepared: None,
            },
            #[cfg(debug_assertions)]
            None,
        )
        .unwrap();
        super::record(
            &tx,
            "r1",
            1_800_000_000,
            &home,
            &super::FEEDS[1],
            super::Got::Archive {
                path: npm_v1.clone(),
                etag: Some("n1".into()),
                downloaded_at: None,
                prepared: None,
            },
            #[cfg(debug_assertions)]
            None,
        )
        .unwrap();
        tx.commit().unwrap();
        (home, store)
    };

    // Budget fits the crates.io delta exactly, leaving 0 bytes for npm's 3 new records:
    // crates.io must stay prepared and npm must drop its preparation and fall back under lock.
    let (home_p, store_p) = seed("prepared");
    let crates_part = home_p.join(super::FOLDER).join("osv-crates.io.zip.part");
    let npm_part = home_p.join(super::FOLDER).join("osv-npm.zip.part");
    std::fs::copy(&crates_v2, &crates_part).unwrap();
    std::fs::copy(&npm_v2, &npm_part).unwrap();
    let mut feeds = vec![
        super::Got::Archive {
            path: crates_part,
            etag: Some("c2".into()),
            downloaded_at: Some(1_800_000_100),
            prepared: None,
        },
        super::Got::Archive {
            path: npm_part,
            etag: Some("n2".into()),
            downloaded_at: Some(1_800_000_100),
            prepared: None,
        },
        super::Got::NotDue,
    ];
    #[cfg(debug_assertions)]
    let gate_dir = {
        let g = dir.0.join("gate");
        std::fs::create_dir_all(&g).unwrap();
        std::fs::canonicalize(g).unwrap()
    };
    #[cfg(debug_assertions)]
    let gate = crate::gate::Gate::parse(&format!("never={}", gate_dir.display())).unwrap();
    super::prepare_all(
        &mut feeds,
        &store_p,
        crate_delta_bytes,
        #[cfg(debug_assertions)]
        Some(&gate),
    )
    .unwrap();
    assert!(matches!(
        feeds[0],
        super::Got::Archive {
            prepared: Some(_),
            ..
        }
    ));
    assert!(matches!(
        feeds[1],
        super::Got::Archive { prepared: None, .. }
    ));
    {
        let mut conn = crate::store::open(&store_p).unwrap();
        let tx = conn.transaction().unwrap();
        for (feed, got) in super::FEEDS.iter().zip(feeds) {
            super::record(
                &tx,
                "r2",
                1_800_000_100,
                &home_p,
                feed,
                got,
                #[cfg(debug_assertions)]
                Some(&gate),
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    #[cfg(debug_assertions)]
    {
        gate.write_counts();
        assert_eq!(
            std::fs::read_to_string(gate_dir.join("counts")).unwrap(),
            "osv-crates.io gather=1\nosv-npm gather=1\nosv-npm under_lock=1\n"
        );
    }

    // Compare row for row against today's path (no preparation).
    let (home_d, store_d) = seed("direct");
    {
        let mut conn = crate::store::open(&store_d).unwrap();
        let tx = conn.transaction().unwrap();
        for (feed, path, etag) in [
            (&super::FEEDS[0], &crates_v2, "c2"),
            (&super::FEEDS[1], &npm_v2, "n2"),
        ] {
            super::record(
                &tx,
                "r2",
                1_800_000_100,
                &home_d,
                feed,
                super::Got::Archive {
                    path: path.clone(),
                    etag: Some(etag.into()),
                    downloaded_at: None,
                    prepared: None,
                },
                #[cfg(debug_assertions)]
                None,
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let dump = |store: &Path, sql: &str| -> Vec<String> {
        let conn = crate::store::open_read_only(store).unwrap();
        let mut st = conn.prepare(sql).unwrap();
        let n = st.column_count();
        st.query_map([], |r| {
            Ok((0..n)
                .map(|i| format!("{:?}", r.get_ref(i).unwrap()))
                .collect::<Vec<_>>()
                .join("|"))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    };
    for sql in [
        "SELECT source, id, modified, withdrawn, kind, summary, severity, cvss, aliases, cwe_ids,
                first_run, first_seen_at, written_run, written_at, gone_at, gone_run
         FROM advisory ORDER BY source, id",
        "SELECT source, advisory, ecosystem, name, normalized, ranges, versions, informational
         FROM advisory_affects ORDER BY source, advisory, name",
        "SELECT source, run_id, at, outcome, reason, etag, sha256, raw_path, entries
         FROM feed_reading ORDER BY id",
        "SELECT at, run_id, entry, reader, text FROM journal ORDER BY seq",
    ] {
        assert_eq!(dump(&store_p, sql), dump(&store_d, sql), "{sql}");
    }

    // The bound is one for all feeds and exact: the two deltas together fit it, and one byte
    // under leaves the second feed to today's path.
    let both = |tag: &str, budget: usize| -> (bool, bool) {
        let (home, store) = seed(tag);
        let folder = home.join(super::FOLDER);
        let (c, n) = (
            folder.join("osv-crates.io.zip.part"),
            folder.join("osv-npm.zip.part"),
        );
        std::fs::copy(&crates_v2, &c).unwrap();
        std::fs::copy(&npm_v2, &n).unwrap();
        let mut feeds = vec![downloaded(c), downloaded(n), super::Got::NotDue];
        super::prepare_all(
            &mut feeds,
            &store,
            budget,
            #[cfg(debug_assertions)]
            None,
        )
        .unwrap();
        (is_prepared(&feeds[0]), is_prepared(&feeds[1]))
    };
    assert_eq!(
        both("both", crate_delta_bytes + npm_delta_bytes),
        (true, true)
    );
    assert_eq!(
        both("both-less", crate_delta_bytes + npm_delta_bytes - 1),
        (true, false)
    );

    // Gone ids are counted too: an archive that only lost three records is prepared within the
    // bytes of their ids and not within one byte less.
    let only_gone = |budget: usize| -> bool {
        let part = home_p.join(super::FOLDER).join("osv-npm.zip.part");
        std::fs::copy(&npm_v1, &part).unwrap();
        let mut feeds = vec![super::Got::NotDue, downloaded(part), super::Got::NotDue];
        super::prepare_all(
            &mut feeds,
            &store_p,
            budget,
            #[cfg(debug_assertions)]
            None,
        )
        .unwrap();
        is_prepared(&feeds[1])
    };
    assert!(only_gone(npm_gone_bytes));
    assert!(!only_gone(npm_gone_bytes - 1));
}
