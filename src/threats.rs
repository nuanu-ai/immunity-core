//! The threat list: the CISA catalogue of known exploited vulnerabilities, read whole on
//! every run. The contract is in docs/threats.md.
//!
//! What is asked of the network never depends on the estate: the request is built from the
//! catalogue's address and the ETag the catalogue itself sent last time, and from nothing
//! else in the store. The catalogue's content is untrusted: it is parsed under a size cap,
//! no path or command is ever taken from it, and its text is escaped wherever it is shown.
//!
//! Threats are not facts, and nothing here judges one against the estate. An entry is judged
//! only through the vulnerability records linked to it, against the projects' lockfiles
//! (`vulnerabilities.rs`); against everything else whether it affects the estate is unknown.

use crate::store;
use crate::tools::{Failed, Run, Stream};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

pub const SOURCE: &str = "cisa-kev";
pub const URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// The curl every Mac has. No other is looked for.
pub const CURL: &str = "/usr/bin/curl";
/// The raw copy's name in the store's folder.
pub const RAW: &str = "cisa-kev.json";
/// The catalogue was about 1.8 MB in 2026. Anything larger than this is not read, however
/// it arrives: compressed or not, from the network or from a file.
pub const MAX_BYTES: u64 = 8 * 1024 * 1024;
/// How long data asked for at every check stays current after the start of the check whose
/// reading was good: two hours, twice the period of the background check. With the service, one
/// check whose download failed leaves it current until the next check asks again. The bound is
/// time and not a count of checks: two checks run by hand a few minutes apart can both fail while
/// it is current, and after a long sleep the first failure finds it not current. The OSV data of
/// crates.io and the CISA catalogue (`CURRENT_FOR`) are both asked for at every check.
pub const CURRENT_FOR_EVERY_CHECK: i64 = 2 * store::CHECK_EVERY;
/// How long the catalogue's last good reading counts as current, in seconds: it is asked for at
/// every check, as crates.io's data is, so it is current for two hours
/// (`CURRENT_FOR_EVERY_CHECK`).
pub const CURRENT_FOR: i64 = CURRENT_FOR_EVERY_CHECK;

/// One entry of the catalogue, its text as the catalogue gives it.
pub struct Entry {
    pub id: String,
    pub vendor: String,
    pub product: String,
    pub name: String,
    pub date_added: String,
}

/// What one attempt to read the catalogue brought.
pub enum Fetched {
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
    },
    /// The catalogue answered that it has not changed since the ETag it was asked with.
    Unchanged,
    Failed(String),
}

/// The arguments curl is run with. They are the same for every user who holds the same
/// version of the catalogue: nothing about the estate is in them.
pub fn request(etag: Option<&str>) -> Vec<String> {
    curl_args(URL, MAX_BYTES, 300, None, etag, "")
}

/// The arguments of one request to a feed: its address, its cap, how long it may take, the
/// file the body goes to instead of stdout, and the ETag the feed itself sent last. The other
/// feeds use the same invocation, so this is the one place it is written.
pub fn curl_args(
    url: &str,
    cap: u64,
    max_time: u32,
    output: Option<&Path>,
    etag: Option<&str>,
    extra: &str,
) -> Vec<String> {
    let (max, time) = (cap.to_string(), max_time.to_string());
    let mut args: Vec<String> = [
        // First, or curl reads ~/.curlrc, which could change what is asked.
        "--disable",
        "--silent",
        "--show-error",
        "--fail",
        "--proto",
        "=https",
        "--compressed",
        "--max-filesize",
        &max,
        "--connect-timeout",
        "30",
        "--max-time",
        &time,
    ]
    .iter()
    .map(|a| a.to_string())
    .collect();
    if let Some(output) = output {
        args.push("--output".to_string());
        args.push(output.display().to_string());
    }
    // curl writes the requested fields after its own messages on stderr.
    args.push("--write-out".to_string());
    args.push(["%{stderr}\\n%{http_code} %header{etag}", extra, "\\n"].concat());
    if let Some(etag) = etag {
        args.push("--header".to_string());
        args.push(format!("If-None-Match: {etag}"));
    }
    args.push(url.to_string());
    args
}

/// What curl's exit and the status line it wrote to stderr say of one request.
pub enum Answer {
    /// The body came, with the ETag the server sent if it is a plain one.
    Body(Option<String>),
    /// "Not modified", in answer to the program's own ETag.
    NotModified,
    Failed(String),
}

pub fn curl_error(status: std::process::ExitStatus, said: &str) -> String {
    let why = said.trim().lines().next().unwrap_or_default().trim_end();
    format!("curl failed, {status}: {why}")
}

/// Reads curl's answer. "Not modified" is believed only when the request carried an ETag.
pub fn answer(status: std::process::ExitStatus, said: &[u8], asked_with_etag: bool) -> Answer {
    let said = String::from_utf8_lossy(said);
    let mut lines = said.lines().map(str::trim).filter(|l| !l.is_empty());
    if !status.success() {
        return Answer::Failed(curl_error(status, &said));
    }
    let last = lines.next_back().unwrap_or_default();
    let (code, sent) = last.split_once(' ').unwrap_or((last, ""));
    match code {
        "200" => Answer::Body(valid_etag(sent.trim())),
        "304" if asked_with_etag => Answer::NotModified,
        other => Answer::Failed(format!("the server answered HTTP {other}")),
    }
}

/// Why a download failed, for a person: a clause in plain words, and whether fixing it is
/// certainly this Mac's or its network's to do. That is so only for a write that failed, a
/// certificate this Mac does not trust, and a proxy that asks for a password or fails its own
/// handshake. For anything else who has to act is not known from here, and it is not said.
#[derive(Debug, PartialEq)]
pub struct Why {
    pub said: &'static str,
    pub yours: bool,
}

const fn not_yours(said: &'static str) -> Why {
    Why { said, yours: false }
}

const fn yours(said: &'static str) -> Why {
    Why { said, yours: true }
}

const NOT_WRITTEN: Why = yours("the download could not be written on this Mac's disk");
const CERTIFICATE: Why = yours(
    "this Mac does not trust the certificate shown for the server: this Mac's clock may be wrong, or the network may inspect encrypted traffic",
);
const PROXY_PASSWORD: Why = yours("the proxy between this Mac and the server asks for a password");
const PROXY_HANDSHAKE: Why =
    yours("the proxy between this Mac and the server failed its own handshake");
const PROXY_REFUSED: Why =
    not_yours("the proxy between this Mac and the server refused the connection");
const REFUSED: Why = not_yours("the server, or something between, refused the download");
const SERVER: Why = not_yours("the server answered with an error");
const CUT: Why = not_yours("the connection was cut off");
pub(crate) const NOT_DATA: Why = not_yours("what came back was not the data asked for");
const OTHER: Why = not_yours("the download failed; what failed is listed with this");
pub(crate) const NOT_UNPACKED: Why =
    not_yours("this Mac could not unpack the download; what failed is listed with this");

/// How a reason begins when the download came and this Mac failed to unpack it, whatever is in
/// it. Whoever writes such a reason begins it with this, and `why` knows it by this alone.
pub(crate) const UNPACKING: &str = "cannot unpack the download on this Mac: ";

/// curl's exit codes, as curl(1) documents them under EXIT CODES, each with fixed words. A
/// code not here is `OTHER`, with curl's own words beside it. 22 and 56 are read further.
const CURL_EXITS: [(u32, Why); 12] = [
    (
        5,
        not_yours("the proxy named for the download could not be looked up"),
    ),
    (6, not_yours("the server's name could not be looked up")),
    (7, not_yours("no connection to the server could be made")),
    (23, NOT_WRITTEN),
    (28, not_yours("the server did not answer in time")),
    (
        35,
        not_yours("the encrypted connection to the server could not be set up"),
    ),
    (
        47,
        not_yours("the server sent the download on too many times"),
    ),
    (52, not_yours("the server answered nothing")),
    (55, CUT),
    (56, CUT),
    (60, CERTIFICATE),
    (97, PROXY_HANDSHAKE),
];

/// Why a download failed, read from the reason the program wrote for it: curl's exit code with
/// what curl said; the HTTP status a server answered; this Mac failing to run curl, to keep what
/// came or to unpack it; or, for anything else, a body that was not the data, one case whatever the source.
pub fn why(reason: &str) -> Why {
    if let Some(rest) = reason.strip_prefix("curl failed, ") {
        // `curl_error` writes `curl failed, exit status: <code>: <what curl said>`.
        let Some((code, said)) = rest
            .strip_prefix("exit status: ")
            .and_then(|r| r.split_once(':'))
        else {
            return OTHER;
        };
        return match code.parse::<u32>() {
            // With `--fail`, `The requested URL returned error: <status>`.
            Ok(22) => status(said.rsplit(' ').next().unwrap_or_default()),
            // The proxy's answer to CONNECT: `CONNECT tunnel failed, response <status>` or
            // `Received HTTP code <status> from proxy after CONNECT`.
            Ok(56) if said.contains("CONNECT") => {
                if said.contains(" 407") {
                    PROXY_PASSWORD
                } else {
                    PROXY_REFUSED
                }
            }
            Ok(code) => CURL_EXITS
                .into_iter()
                .find(|(c, _)| *c == code)
                .map_or(OTHER, |(_, w)| w),
            Err(_) => OTHER,
        };
    }
    if let Some(code) = reason.strip_prefix("the server answered HTTP ") {
        return status(code);
    }
    if reason.starts_with(UNPACKING) {
        return NOT_UNPACKED;
    }
    // This Mac could not run curl or keep what came: not an answer from anyone.
    if LOCAL.iter().any(|p| reason.starts_with(p)) {
        return OTHER;
    }
    NOT_DATA
}

/// How a reason begins when this Mac could not run curl or keep what came.
const LOCAL: [&str; 6] = [
    "cannot run ",
    "curl did not finish",
    "cannot make ",
    "cannot update ",
    "cannot read ",
    "could not be read",
];

/// What an HTTP status other than the data's says. A refusal may come from the server or from
/// anything between, so who has to act is not known; a proxy asking for a password is.
fn status(code: &str) -> Why {
    match code {
        "407" => PROXY_PASSWORD,
        "401" | "403" | "451" => REFUSED,
        _ => SERVER,
    }
}

pub(crate) fn curl_failed(curl: &Path, err: Failed) -> String {
    match err {
        Failed::Start(e) => format!("cannot run {}: {e}", curl.display()),
        Failed::TimedOut {
            limit,
            output_held_open: false,
        } => format!("curl did not finish in {} seconds", limit.as_secs()),
        Failed::TimedOut {
            limit,
            output_held_open: true,
        } => format!(
            "curl did not finish: output was still held open after {} seconds",
            limit.as_secs()
        ),
        Failed::Over {
            stream: Stream::Stdout,
            ..
        } => larger(),
        Failed::Over {
            stream: Stream::Stderr,
            cap,
        } => format!("curl did not finish: error output larger than the cap of {cap} bytes"),
        Failed::Signaled(sig) => format!("curl failed, signal: {sig}: "),
        Failed::Io(e) => format!("curl did not finish: {e}"),
    }
}

/// Fetches the catalogue with curl. The body is read from curl's output under the cap, so
/// a body that decompresses to more than the cap is not read either.
pub fn fetch(curl: &Path, etag: Option<&str>) -> Fetched {
    // curl's own `--max-time` is 300 s (`request`); 315 s gives curl 15 s of grace to exit 28 on a
    // slow server while bounding a wedged curl. Never run by the watcher.
    const LIMIT: Duration = Duration::from_secs(300 + 15);
    // curl runs with `--silent --show-error` and prints one status/ETag line on stderr; 64 KiB
    // matches `osv::SAID_CAP`.
    const STDERR_CAP: u64 = 64 * 1024;
    let out = match Run::new(curl, LIMIT)
        .args(request(etag))
        .stdout(MAX_BYTES)
        .stderr(STDERR_CAP)
        .output()
    {
        Ok(out) => out,
        Err(e) => return Fetched::Failed(curl_failed(curl, e)),
    };
    match answer(out.status, &out.stderr, etag.is_some()) {
        Answer::Body(etag) => Fetched::Body {
            bytes: out.stdout,
            etag,
        },
        Answer::NotModified => Fetched::Unchanged,
        Answer::Failed(reason) => Fetched::Failed(reason),
    }
}

/// An ETag goes back to the server in a header, so only a plain one is kept.
pub fn valid_etag(etag: &str) -> Option<String> {
    let plain =
        !etag.is_empty() && etag.len() <= 256 && etag.bytes().all(|b| (0x21..=0x7e).contains(&b));
    plain.then(|| etag.to_string())
}

/// Reads a saved copy of the catalogue instead of fetching it.
pub fn read_file(path: &Path) -> Fetched {
    match crate::open::open(path, crate::open::Reach::Given, MAX_BYTES) {
        Ok((file, _)) => match capped(file) {
            Ok(bytes) => Fetched::Body { bytes, etag: None },
            Err(reason) => Fetched::Failed(reason),
        },
        Err(crate::open::Refused::Over(_)) => Fetched::Failed(larger()),
        Err(e) => Fetched::Failed(format!("cannot read {}: {e}", path.display())),
    }
}

fn capped(from: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    from.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("could not be read: {e}"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(larger());
    }
    Ok(bytes)
}

fn larger() -> String {
    format!("larger than the cap of {MAX_BYTES} bytes")
}

/// The entries of the catalogue, in its order, each id once. Anything that is not the
/// catalogue's shape fails the whole reading: a reading that dropped an entry would mark
/// it gone.
pub fn parse(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let doc: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("not JSON: {e}"))?;
    let list = doc
        .get("vulnerabilities")
        .and_then(serde_json::Value::as_array)
        .ok_or("no list of vulnerabilities")?;
    if list.is_empty() {
        return Err("the list of vulnerabilities is empty".to_string());
    }
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    for (i, item) in list.iter().enumerate() {
        let text = |key: &str| {
            item.get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let id = text("cveID");
        if !cve_id(&id) {
            return Err(format!("entry {} has no valid CVE id", i + 1));
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        entries.push(Entry {
            vendor: text("vendorProject"),
            product: text("product"),
            name: text("vulnerabilityName"),
            date_added: text("dateAdded"),
            id,
        });
    }
    Ok(entries)
}

/// `CVE-<digits>-<digits>`. The id is a key and will be part of what is asked of public
/// indexes, so nothing else is taken.
fn cve_id(id: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match id.strip_prefix("CVE-").and_then(|r| r.split_once('-')) {
        Some((year, number)) => digits(year) && digits(number),
        None => false,
    }
}

/// One reading of the catalogue as the store keeps it.
#[derive(Default)]
pub struct Reading {
    pub outcome: &'static str,
    pub reason: Option<String>,
    pub etag: Option<String>,
    pub sha256: Option<String>,
    pub raw_path: Option<String>,
    pub entries: Option<usize>,
}

pub fn put_reading(tx: &Transaction, run_id: &str, at: i64, r: &Reading) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO feed_reading (source, run_id, at, outcome, reason, etag, sha256,
                                   raw_path, entries)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            SOURCE,
            run_id,
            at,
            r.outcome,
            r.reason,
            r.etag,
            r.sha256,
            r.raw_path,
            r.entries.map(|n| n as i64)
        ],
    )?;
    Ok(())
}

/// The latest reading that read the catalogue, and when it was taken.
pub fn last_good(conn: &Connection) -> rusqlite::Result<Option<(i64, Reading)>> {
    conn.query_row(
        "SELECT at, etag, sha256, raw_path FROM feed_reading
         WHERE source = ?1 AND outcome != 'failed' ORDER BY id DESC LIMIT 1",
        [SOURCE],
        |r| {
            Ok((
                r.get(0)?,
                Reading {
                    etag: r.get(1)?,
                    sha256: r.get(2)?,
                    raw_path: r.get(3)?,
                    ..Reading::default()
                },
            ))
        },
    )
    .optional()
}

/// The ETag to ask the catalogue with: the one it sent with its latest reading that read it.
/// Read before the run lock is taken, from the store opened to read, or with no store yet.
pub fn last_etag(conn: Option<&Connection>) -> rusqlite::Result<Option<String>> {
    let Some(conn) = conn else {
        return Ok(None);
    };
    Ok(last_good(conn)?.and_then(|(_, r)| r.etag))
}

/// How many threats the catalogue held at its latest reading that read it.
pub fn held(conn: &Connection) -> rusqlite::Result<usize> {
    conn.query_row(
        "SELECT COUNT(*) FROM threat WHERE source = ?1 AND gone_at IS NULL",
        [SOURCE],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n as usize)
}

/// Brings the threat list in line with a reading of the whole catalogue. A threat is new
/// when its id is in the reading and not in the list, which includes one that left and came
/// back. A threat that is no longer in the catalogue is kept with the time it left. What it
/// changed is in the journal, where `catalogue` counts it.
pub fn record(tx: &Transaction, run_id: &str, at: i64, entries: &[Entry]) -> rusqlite::Result<()> {
    let first = !tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM threat WHERE source = ?1)",
        [SOURCE],
        |r| r.get::<_, bool>(0),
    )?;
    let present: BTreeMap<String, String> = tx
        .prepare("SELECT id, name FROM threat WHERE source = ?1 AND gone_at IS NULL")?
        .query_map([SOURCE], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut upsert = tx.prepare(
        "INSERT INTO threat (source, id, vendor, product, name, date_added, first_run,
                             first_seen_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (source, id) DO UPDATE SET
             vendor = excluded.vendor, product = excluded.product, name = excluded.name,
             date_added = excluded.date_added, gone_at = NULL, gone_run = NULL",
    )?;
    for e in entries {
        upsert.execute(params![
            SOURCE,
            e.id,
            e.vendor,
            e.product,
            e.name,
            e.date_added,
            run_id,
            at
        ])?;
        if !first && !present.contains_key(&e.id) {
            store::journal_threat(tx, at, run_id, "threat_added", SOURCE, Some(&e.id), &e.name)?;
        }
    }
    let ids: BTreeSet<&str> = entries.iter().map(|e| e.id.as_str()).collect();
    let mut mark_gone =
        tx.prepare("UPDATE threat SET gone_at = ?1, gone_run = ?2 WHERE source = ?3 AND id = ?4")?;
    for (id, name) in present.iter().filter(|(id, _)| !ids.contains(id.as_str())) {
        mark_gone.execute(params![at, run_id, SOURCE, id])?;
        store::journal_threat(tx, at, run_id, "threat_gone", SOURCE, Some(id), name)?;
    }
    if first {
        let count = entries.len().to_string();
        store::journal_threat(tx, at, run_id, "threats_first_read", SOURCE, None, &count)?;
    }
    Ok(())
}

/// What the latest reading of the threat catalogue found.
pub enum Catalogue {
    /// Read whole: how many entries it holds, how many are new and how many left it.
    Read {
        total: usize,
        new: usize,
        gone: usize,
        first: bool,
        at: i64,
    },
    /// Not changed since the last reading.
    Unchanged { total: usize, at: i64 },
    /// Not read, and when it was last read, with how many entries it held then.
    Failed {
        reason: String,
        last: Option<(i64, usize)>,
        at: i64,
    },
}

/// The latest reading of the threat catalogue, with what it changed in the threat list.
pub fn catalogue(conn: &Connection) -> rusqlite::Result<Option<Catalogue>> {
    type Row = (i64, String, i64, String, Option<String>, Option<i64>);
    let latest: Option<Row> = conn
        .query_row(
            "SELECT id, run_id, at, outcome, reason, entries FROM feed_reading
             WHERE source = ?1 ORDER BY id DESC LIMIT 1",
            [SOURCE],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    let Some((id, run_id, at, outcome, reason, entries)) = latest else {
        return Ok(None);
    };
    let total = entries.unwrap_or_default() as usize;
    let journaled = |entry: &str| -> rusqlite::Result<usize> {
        conn.query_row(
            "SELECT COUNT(*) FROM journal WHERE run_id = ?1 AND reader = ?2 AND entry = ?3",
            params![run_id, SOURCE, entry],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n as usize)
    };
    Ok(Some(match outcome.as_str() {
        "read" => Catalogue::Read {
            total,
            new: journaled("threat_added")?,
            gone: journaled("threat_gone")?,
            first: journaled("threats_first_read")? > 0,
            at,
        },
        "unchanged" => Catalogue::Unchanged { total, at },
        _ => {
            let last: Option<i64> = conn
                .query_row(
                    "SELECT at FROM feed_reading
                     WHERE source = ?1 AND outcome != 'failed' AND id < ?2
                     ORDER BY id DESC LIMIT 1",
                    params![SOURCE, id],
                    |r| r.get(0),
                )
                .optional()?;
            let held = held(conn)?;
            Catalogue::Failed {
                reason: reason.unwrap_or_default(),
                last: last.map(|at| (at, held)),
                at,
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A curl that says more than a pipe holds on stderr before any output, then writes past
    /// the cap and stays, ends the download at once with the cap as its reason.
    #[test]
    fn a_curl_that_fills_its_error_stream_or_passes_the_cap_does_not_hold_the_download() {
        let dir = crate::common::Scratch::new("threats-fetch-stand-in");
        let curl = dir.join("curl");
        let script = format!(
            "/usr/bin/head -c 262144 /dev/zero >&2\n\
             /usr/bin/head -c {} /dev/zero\nexec /bin/sleep 60",
            MAX_BYTES + 1
        );
        crate::common::script(&curl, &script);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reason = match fetch(&curl, None) {
                Fetched::Failed(reason) => reason,
                _ => "not a failure".to_string(),
            };
            let _ = tx.send(reason);
        });
        let reason = rx
            .recv_timeout(crate::common::GIVE_UP)
            .expect("the download was held");
        assert!(reason.contains("larger than the cap"), "{reason}");
    }

    #[test]
    fn a_failed_download_is_told_by_what_curl_says_and_who_acts_only_when_that_is_certain() {
        // The samples are curl's own messages for each exit code (curl(1), EXIT CODES), as
        // `curl_error` writes them into the reason, and the program's own reasons. Telling a
        // person "the network blocked it, ask whoever runs it" when the server refused, or
        // when this Mac's proxy setting names nothing, sends them to the wrong place.
        let curl = |code: u32, said: &str| {
            why(&format!(
                "curl failed, exit status: {code}: curl: ({code}) {said}"
            ))
        };
        let words = |code: u32| CURL_EXITS.iter().find(|(c, _)| *c == code).unwrap().1.said;
        let cases = [
            (
                curl(5, "Could not resolve proxy: invented-proxy.example"),
                not_yours(words(5)),
            ),
            (
                curl(6, "Could not resolve host: www.cisa.gov"),
                not_yours(words(6)),
            ),
            (
                curl(7, "Failed to connect to www.cisa.gov port 443 after 4 ms"),
                not_yours(words(7)),
            ),
            (
                curl(
                    23,
                    "Failure writing output to destination, passed 16384 returned 0",
                ),
                NOT_WRITTEN,
            ),
            (
                curl(28, "Connection timed out after 30001 milliseconds"),
                not_yours(words(28)),
            ),
            (
                curl(
                    35,
                    "LibreSSL SSL_connect: SSL_ERROR_SYSCALL in connection to www.cisa.gov:443",
                ),
                not_yours(words(35)),
            ),
            (
                curl(47, "Maximum (50) redirects followed"),
                not_yours(words(47)),
            ),
            (curl(52, "Empty reply from server"), not_yours(words(52))),
            (curl(55, "Send failure: Broken pipe"), CUT),
            (curl(56, "Recv failure: Connection reset by peer"), CUT),
            (
                curl(56, "CONNECT tunnel failed, response 407"),
                PROXY_PASSWORD,
            ),
            (
                curl(56, "Received HTTP code 403 from proxy after CONNECT"),
                PROXY_REFUSED,
            ),
            (curl(97, "SOCKS: unable to connect"), PROXY_HANDSHAKE),
            (
                curl(60, "SSL certificate problem: certificate is not yet valid"),
                CERTIFICATE,
            ),
            (
                curl(
                    60,
                    "SSL: certificate subject name 'invented' does not match target host name 'www.cisa.gov'",
                ),
                CERTIFICATE,
            ),
            (
                curl(77, "error setting certificate verify locations"),
                OTHER,
            ),
            (curl(22, "The requested URL returned error: 401"), REFUSED),
            (curl(22, "The requested URL returned error: 403"), REFUSED),
            (curl(22, "The requested URL returned error: 451"), REFUSED),
            (
                curl(22, "The requested URL returned error: 407"),
                PROXY_PASSWORD,
            ),
            (curl(22, "The requested URL returned error: 503"), SERVER),
            (why("the server answered HTTP 403"), REFUSED),
            (why("the server answered HTTP 407"), PROXY_PASSWORD),
            (why("the server answered HTTP 302"), SERVER),
            // A body that is not the data, one case whatever the source.
            (why("not JSON: expected value at line 1 column 1"), NOT_DATA),
            (why("no list of vulnerabilities"), NOT_DATA),
            (why("not a zip archive"), NOT_DATA),
            (why("the archive holds no records"), NOT_DATA),
            (why("curl failed, signal: 9 (SIGKILL): "), OTHER),
            (why("curl failed, exit status: x: y"), OTHER),
            (
                why("cannot run /usr/bin/curl: No such file (os error 2)"),
                OTHER,
            ),
            (why("curl did not finish: interrupted"), OTHER),
            (why("cannot make /invented: denied"), OTHER),
            (why("cannot read /invented: denied"), OTHER),
            (why("could not be read: broken pipe"), OTHER),
        ];
        for (i, (got, want)) in cases.into_iter().enumerate() {
            assert_eq!(got, want, "case {i}");
        }
        // Who has to act is said only for these.
        let all = CURL_EXITS.iter().map(|(_, w)| w).chain([
            &PROXY_PASSWORD,
            &PROXY_REFUSED,
            &REFUSED,
            &SERVER,
            &NOT_DATA,
            &NOT_UNPACKED,
            &OTHER,
        ]);
        let yours: Vec<&str> = all.filter(|w| w.yours).map(|w| w.said).collect();
        assert_eq!(
            yours,
            [
                NOT_WRITTEN.said,
                CERTIFICATE.said,
                PROXY_HANDSHAKE.said,
                PROXY_PASSWORD.said
            ]
        );
        // A wrong clock is named first, as the likelier cause on a person's Mac.
        let clock = CERTIFICATE.said.find("clock").expect("check the clock");
        let inspect = CERTIFICATE
            .said
            .find("inspect")
            .expect("inspect the certificate");
        assert!(clock < inspect);
    }

    fn catalogue(ids: &[serde_json::Value]) -> Vec<u8> {
        let list: Vec<serde_json::Value> = ids
            .iter()
            .map(|id| serde_json::json!({ "cveID": id, "vendorProject": "Examplesoft" }))
            .collect();
        serde_json::json!({ "vulnerabilities": list })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn an_entry_whose_id_is_not_a_plain_cve_id_fails_the_whole_reading() {
        // The id is the key of the threat list and will be part of what is asked of public
        // indexes: no path, no markup, nothing but the CVE id's own shape is taken.
        for id in [
            serde_json::json!(null),
            serde_json::json!(20990001),
            serde_json::json!(""),
            serde_json::json!("CVE-"),
            serde_json::json!("CVE-2099"),
            serde_json::json!("CVE-2099-"),
            serde_json::json!("CVE--0001"),
            serde_json::json!("cve-2099-0001"),
            serde_json::json!("CVE-2099-0001/../x"),
            serde_json::json!("CVE-20x9-0001"),
        ] {
            let bytes = catalogue(&[serde_json::json!("CVE-2099-0002"), id.clone()]);
            assert_eq!(
                parse(&bytes).err().as_deref(),
                Some("entry 2 has no valid CVE id"),
                "{id}"
            );
        }
        let ok = parse(&catalogue(&[serde_json::json!("CVE-2099-123456")])).unwrap();
        assert_eq!(ok[0].id, "CVE-2099-123456");
        assert_eq!(ok[0].vendor, "Examplesoft");
    }

    #[test]
    fn an_id_listed_twice_is_one_threat() {
        // Counted twice, one new threat would be reported as two.
        let id = serde_json::json!("CVE-2099-0001");
        let entries = parse(&catalogue(&[id.clone(), id])).unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn an_etag_that_is_not_plain_is_never_sent_back() {
        // The ETag comes from the server and goes back to it in a header on the next run.
        assert_eq!(
            valid_etag("W/\"5f2c-61a\"").as_deref(),
            Some("W/\"5f2c-61a\"")
        );
        for bad in ["", "\"a b\"", "\"a\tb\"", "\"\u{7f}\"", "\"é\""] {
            assert_eq!(valid_etag(bad), None, "{bad:?}");
        }
        assert_eq!(valid_etag(&"a".repeat(256)).map(|e| e.len()), Some(256));
        assert_eq!(valid_etag(&"a".repeat(257)), None);
    }

    #[test]
    fn recording_the_catalogue_tracks_new_entries_and_entries_that_left() {
        let dir = crate::common::Scratch::new("threats-record");
        let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let entry = |id: &str, name: &str| Entry {
            id: id.to_string(),
            vendor: "Examplesoft".to_string(),
            product: "Tool".to_string(),
            name: name.to_string(),
            date_added: "2026-01-01".to_string(),
        };
        let tx = conn.transaction().unwrap();
        record(
            &tx,
            "r1",
            100,
            &[entry("CVE-2099-0001", "A"), entry("CVE-2099-0002", "B")],
        )
        .unwrap();
        tx.commit().unwrap();
        assert_eq!(held(&conn).unwrap(), 2);

        let tx = conn.transaction().unwrap();
        record(
            &tx,
            "r2",
            200,
            &[entry("CVE-2099-0002", "B"), entry("CVE-2099-0003", "C")],
        )
        .unwrap();
        tx.commit().unwrap();
        assert_eq!(held(&conn).unwrap(), 2);
        let events: Vec<(String, Option<String>)> = conn
            .prepare("SELECT entry, subject FROM journal WHERE reader = ?1 ORDER BY seq")
            .unwrap()
            .query_map([SOURCE], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            events,
            vec![
                ("threats_first_read".to_string(), None),
                (
                    "threat_added".to_string(),
                    Some("CVE-2099-0003".to_string())
                ),
                ("threat_gone".to_string(), Some("CVE-2099-0001".to_string())),
            ]
        );
    }
}
