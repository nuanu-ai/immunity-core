//! The `servers` reader: what is installed on servers, read from the files the owner's
//! read-only sweep leaves behind. It never connects anywhere; it only reads files.
//!
//! One file per server, `<name>.txt`, made of sections that start with a `##<section>`
//! line, as `scripts/probe.sh` prints them. A file is a complete read only if it reaches
//! `##end`. `##taken_at` is when the probe ran, in UTC seconds. A visit that failed leaves
//! `<name>.failed` next to it, and the earlier `<name>.txt` as it was.
//!
//! `##results` says what each command of the probe returned. A reading a failed command feeds is
//! not full, and what was known from that command alone stays (`Outcome::may_go`).

use crate::lifecycle::Fact;
use crate::open::{Reach, UNCAPPED};
use crate::store::{Cause, Gap, Lack, Statement};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::UNIX_EPOCH;

pub const READER: &str = crate::store::SERVERS_READER;
pub const BASIS: &str = "observed";
pub const PACKAGES: &str = "system packages";
/// The source package and version each system package was built from.
pub const SOURCES: &str = "system package sources";
/// The distribution and its version as the system gives them in its os-release file.
pub const RELEASE: &str = "system release";
/// The package that owns the running kernel.
pub const KERNEL_PACKAGE: &str = "running kernel package";
pub const CONTAINERS: &str = "containers";
/// Every `*_VERSION` variable of a running container: the sweep prints all of them.
pub const VARIABLES: &str = "container version variables";
/// What is inside a container as a whole. Only the kind above is read, so this reading is
/// never full and makes no assertions: nothing may claim a container was read.
pub const CONTENTS: &str = "container contents";
/// Kinds an earlier version read and this one does not, with why. What an earlier version
/// read of one stays live until a run retracts it, once, with this reason: a fact nothing
/// reads any more must not look as if it were still read.
///
/// The WordPress core version was read from a file inside each container whose image name
/// held `wordpress`, by a command run inside it: a rule for one product, whose result nothing
/// judged. A container of WordPress's own image gives its version as `WORDPRESS_VERSION`, read
/// with every other version variable. What that does not follow is a core updated in place
/// inside the container.
pub const RETIRED: [(&str, &str); 1] = [(
    "wordpress core version",
    "the probe no longer reads WordPress's version file inside a container; a container's WORDPRESS_VERSION variable is read with its other version variables",
)];
/// The names and addresses the server gives itself. A file without them has no such
/// reading and links to nothing.
pub const IDENTITY: &str = "own names and addresses";

/// Interfaces of container networks and virtual bridges, by the prefixes Docker, libvirt,
/// LXC, LXD, Podman and Kubernetes give them. Their addresses repeat from server to server,
/// so they name no one machine.
const BRIDGES: [&str; 11] = [
    "docker", "br-", "virbr", "lxcbr", "lxdbr", "podman", "cni", "flannel", "cali", "cilium",
    "kube",
];

pub const NOT_COMPLETE: &str = "the sweep of this server did not complete";
/// The sections of what is installed that `scripts/probe.sh` prints on every server, whatever
/// is installed there. A complete file that lacks one came from an earlier probe, which printed
/// another shape, and this build does not read it.
const SECTIONS: [&str; 6] = [
    "os_release",
    "kernel_package",
    "package_managers",
    DPKG,
    "docker_access",
    "results",
];
/// What every reading of a file from an earlier probe says; the script on this Mac is that one too.
pub const OLDER_PROBE: &str = "the file came from an earlier probe, which this version does not read; run `immunity servers`, which writes the server check again, and then run the server check";
/// dpkg's list with each package's status and source.
const DPKG: &str = "dpkg_with_source";
const NO_RIGHTS: &str = "no rights to list containers";
const CONTENTS_PARTIAL: &str = "only version variables are read";
/// What the probe prints when docker refused, and when there is no docker.
const REFUSED: &str = "no access";
const NOT_INSTALLED: &str = "docker not installed";

/// The sweep's latest visit to the server: whether it reached the server and the probe
/// completed. The readings of what is on the server keep their own coverage and time; this
/// one says when the latest attempt failed and why, next to them.
pub const VISIT: &str = "sweep visit";
/// What this build has no reader for on a server, in its own words.
pub const PACKAGE_MANAGER: &str = "package manager";
pub const OTHER_MANAGER: &str = "a package manager the probe does not look for";
pub const CONTAINER_CONTENTS: &str = "container contents other than version variables";

/// What the sweep left for one server: its reading, its failed visit, or both.
pub struct Input {
    pub name: String,
    /// `<name>.txt`, the latest reading. `None` when there is none.
    pub file: Option<File>,
    /// `<name>.failed`, left when the latest visit failed.
    pub failed: Option<Failure>,
}

/// One server file as it was found.
pub struct File {
    /// `None` when the file could not be read.
    pub raw: Option<Vec<u8>>,
    /// When the file was last written, UTC seconds: the time of the reading when the file
    /// does not say when the probe ran.
    pub modified: i64,
}

/// A visit that failed: when, from the file's first line, and why, from the last line ssh
/// printed, which is where it says what went wrong.
pub struct Failure {
    pub at: i64,
    pub reason: String,
}

impl Failure {
    pub fn parse(text: &str, modified: i64) -> Failure {
        let mut lines = text.lines();
        let at = lines.next().and_then(|l| l.trim().parse().ok());
        let reason = lines.map(str::trim).rfind(|l| !l.is_empty());
        Failure {
            at: at.unwrap_or(modified),
            reason: reason.unwrap_or("the visit left no reason").to_string(),
        }
    }
}

/// The failed visit left under this name in the folder, if any.
pub fn failure(dir: &Path, name: &str) -> Option<Failure> {
    let path = dir.join(format!("{name}.{}", crate::sweep::FAILED));
    let meta = std::fs::metadata(&path).ok()?;
    let text = ends(&path, meta.len()).unwrap_or_default();
    Some(Failure::parse(&text, seconds(meta.modified().ok())))
}

/// How much of a `.failed` file is read. One of up to `FAILED_WHOLE` bytes is read whole. Of a
/// longer one, the time is the first line within its first `FAILED_WHOLE` bytes, and the reason
/// the last line within the last `FAILED_TAIL` bytes before the blank space at its end, of which
/// at most `FAILED_BLANK` bytes are passed over.
const FAILED_WHOLE: u64 = 4352;
const FAILED_TAIL: u64 = 4 << 10;
const FAILED_BLANK: u64 = 1 << 20;

/// The two ends of a `.failed` file. What ssh printed comes from the far side of the network
/// and may be of any length, so it is bounded here, where it is read: a reason is never longer
/// than `FAILED_TAIL` bytes.
fn ends(path: &Path, len: u64) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let (mut file, _) =
        crate::open::open(path, Reach::Own, UNCAPPED).map_err(std::io::Error::other)?;
    let mut head = Vec::new();
    (&mut file).take(FAILED_WHOLE).read_to_end(&mut head)?;
    if len <= FAILED_WHOLE {
        return Ok(String::from_utf8_lossy(&head).into_owned());
    }
    let end = text_end(&mut file, len)?;
    if end <= FAILED_WHOLE {
        head.truncate(end as usize);
        return Ok(String::from_utf8_lossy(&head).into_owned());
    }
    let mut tail = Vec::new();
    file.seek(SeekFrom::Start(end - FAILED_TAIL))?;
    file.take(FAILED_TAIL).read_to_end(&mut tail)?;
    let head = String::from_utf8_lossy(&head);
    Ok(format!(
        "{}\n{}",
        head.lines().next().unwrap_or_default(),
        String::from_utf8_lossy(&tail)
    ))
}

/// Where the text of a file of `len` bytes ends: before the blank space at its end, of which at
/// most `FAILED_BLANK` bytes are passed over, read backwards a block at a time.
fn text_end(file: &mut std::fs::File, len: u64) -> std::io::Result<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut block = [0u8; 4096];
    let mut end = len;
    while end > 0 && len - end < FAILED_BLANK {
        let from = end.saturating_sub(block.len() as u64);
        let n = (end - from) as usize;
        file.seek(SeekFrom::Start(from))?;
        file.read_exact(&mut block[..n])?;
        match block[..n].iter().rposition(|b| !b.is_ascii_whitespace()) {
            Some(i) => return Ok(from + i as u64 + 1),
            None => end = from,
        }
    }
    Ok(end)
}

fn seconds(t: Option<std::time::SystemTime>) -> i64 {
    t.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64)
}

/// Whether a server file is a complete reading.
pub fn complete(text: &str) -> bool {
    sections(text).contains_key("end")
}

/// Whether a complete file came from an earlier probe.
pub fn from_earlier_probe(text: &str) -> bool {
    let s = sections(text);
    !SECTIONS.iter().all(|k| s.contains_key(k))
}

/// What one reading of one server, or of one container on it, found.
pub struct Outcome {
    /// The server's or the container's entity id.
    pub scope: String,
    pub kind: &'static str,
    pub completeness: &'static str,
    pub reason: Option<String>,
    /// Why the reading is incomplete, and what this build has no reader for in it.
    pub gap: Gap,
    pub statements: Vec<Statement>,
    /// What the reading leaves unknown, else it is compared whole. `None`: nothing to compare.
    unknown: Option<Vec<Unknown>>,
}

/// What a reading that is not whole leaves unknown.
enum Unknown {
    /// All that is said of these ids, and of all under one that ends in `/`.
    Under(Vec<String>),
    /// What these predicates say.
    Says(&'static [&'static str]),
    /// The names a server gives itself, and its addresses.
    Names,
    Addresses,
}

impl Outcome {
    /// Whether what is known is compared with this reading at all.
    pub fn compared(&self) -> bool {
        self.unknown.is_some()
    }

    /// Whether a fact goes when the reading does not find it again.
    pub fn may_go(&self, f: &Fact) -> bool {
        let address = f.object.parse::<std::net::IpAddr>().is_ok();
        let holds = |u: &Unknown| match u {
            Unknown::Under(ids) => ids
                .iter()
                .any(|id| f.subject == id || id.ends_with('/') && f.subject.starts_with(id)),
            Unknown::Says(predicates) => predicates.contains(&f.predicate),
            Unknown::Names => !address,
            Unknown::Addresses => address,
        };
        (self.unknown.as_ref()).is_some_and(|unknown| !unknown.iter().any(holds))
    }
}

/// Why a reading is not full, and what that leaves unknown.
type Miss = (Cause, String, Unknown);

/// What the commands of the probe returned, by their names in `##results`.
struct Results<'a>(BTreeMap<&'a str, &'a str>);

impl Results<'_> {
    /// Whether the server has no such tool, which is no failure.
    fn absent(&self, name: &str) -> bool {
        self.0.get(name) == Some(&"absent")
    }

    /// What is not read when the command failed, or when the probe left no result of it.
    /// `command` is how a person knows it. A status that is no number is not repeated.
    fn failed(&self, name: &str, command: &str, unknown: Unknown) -> Option<Miss> {
        let status = self.0.get(name).copied().unwrap_or_default();
        let why = match status.parse::<u8>() {
            _ if ["0", "absent"].contains(&status) => return None,
            Ok(n) => format!("`{command}` failed on the server with status {n}"),
            Err(_) => format!("the probe left no result of `{command}`"),
        };
        Some((Cause::Failed, why, unknown))
    }
}

/// Every server in the folder by name: each `<name>.txt`, except the sweep's own `skip.txt`,
/// and each `<name>.failed`. An error if the folder cannot be listed; a file that cannot be
/// read is still a server we know about.
pub fn inputs(dir: &Path) -> Result<Vec<Input>, String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    let failed = format!(".{}", crate::sweep::FAILED);
    let mut out: BTreeMap<String, Input> = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
        let path = entry.path();
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let (name, txt) = match (
            file_name.strip_suffix(".txt"),
            file_name.strip_suffix(failed.as_str()),
        ) {
            (Some(name), _) => (name, true),
            (_, Some(name)) => (name, false),
            _ => continue,
        };
        if name.is_empty()
            || entry.file_name() == crate::sweep::SKIP
            || !entry.file_type().is_ok_and(|t| t.is_file())
        {
            continue;
        }
        let input = out.entry(name.to_string()).or_insert_with(|| Input {
            name: name.to_string(),
            file: None,
            failed: None,
        });
        if txt {
            input.file = Some(File {
                raw: crate::open::read(&path, Reach::Own, UNCAPPED).ok(),
                modified: seconds(entry.metadata().and_then(|m| m.modified()).ok()),
            });
        } else {
            input.failed = failure(dir, name);
        }
    }
    Ok(out.into_values().collect())
}

/// Lines of each section, with their line numbers, counted from 1.
type Sections<'a> = BTreeMap<&'a str, Vec<(usize, &'a str)>>;

fn sections(text: &str) -> Sections<'_> {
    let mut out = Sections::new();
    let mut current = None;
    for (i, line) in text.lines().enumerate() {
        if let Some(name) = line.strip_prefix("##") {
            let name = name.trim();
            out.entry(name).or_default();
            current = Some(name);
        } else if let Some(name) = current {
            out.entry(name).or_default().push((i + 1, line));
        }
    }
    out
}

/// The non-empty rows of a section, split at the first tab.
fn pairs<'a>(sections: &Sections<'a>, name: &str) -> Vec<(usize, &'a str, &'a str)> {
    let rows = sections.get(name).map(Vec::as_slice).unwrap_or_default();
    rows.iter()
        .filter_map(|(n, line)| {
            let (a, b) = line.split_once('\t')?;
            let (a, b) = (a.trim(), b.trim());
            (!a.is_empty() && !b.is_empty()).then_some((*n, a, b))
        })
        .collect()
}

fn first_line<'a>(sections: &Sections<'a>, name: &str) -> Option<(usize, &'a str)> {
    let (n, line) = sections.get(name)?.first()?;
    let line = line.trim();
    (!line.is_empty()).then_some((*n, line))
}

/// When the probe ran, from `##taken_at`, if the file says.
pub fn taken_at(text: &str) -> Option<i64> {
    first_line(&sections(text), "taken_at").and_then(|(_, t)| t.parse().ok())
}

/// The readings of one server file. `raw_file` is the saved copy, relative to the store's
/// folder. A file that does not reach `##end` is a read that did not happen, and so is one that
/// lacks a section every probe of this version prints (`SECTIONS`).
pub fn readings(machine: &str, text: &str, raw_file: &str) -> Vec<Outcome> {
    let s = sections(text);
    if !s.contains_key("end") {
        return nothing_read(machine, NOT_COMPLETE);
    }
    let results = pairs(&s, "results").into_iter();
    let results = Results(results.map(|(_, name, status)| (name, status)).collect());
    let mut out = Vec::new();

    if s.contains_key("names") {
        out.push(own_names(machine, &s, &results, raw_file));
    }
    if from_earlier_probe(text) {
        // Its names are not compared: they tell `immunity servers` which files are of one machine.
        let statements = out.pop().map(|o| o.statements).unwrap_or_default();
        out = nothing_read(machine, OLDER_PROBE);
        out.push(Outcome {
            statements,
            ..not_read(machine, IDENTITY, Cause::Failed, OLDER_PROBE)
        });
        return out;
    }

    // The release, as the os-release file gives it. Never derived from the pretty name.
    out.push(release(machine, &s, &results, raw_file));

    // System packages, with the system itself, the sources they were built from and the
    // package that owns the running kernel. These three are read only through dpkg.
    let dpkg = debs(&s);
    let managers: Vec<&str> = s
        .get("package_managers")
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|(_, l)| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    let unread: Vec<&str> = managers.iter().copied().filter(|m| *m != "dpkg").collect();
    let no_reader = !managers.contains(&"dpkg");
    match packages_not_read(machine, &results, &dpkg, &unread, no_reader) {
        Some(not_read) => out.extend(not_read),
        None => {
            out.push(packages(machine, &s, &results, raw_file, &dpkg, &unread));
            out.push(package_sources(machine, &results, raw_file, &dpkg, &unread));
            out.push(kernel_owner(machine, &s, &results, raw_file));
        }
    }

    let (listed, containers) = container_list(machine, &s, &results, raw_file);
    out.push(listed);
    // What is inside each running container, one reading per kind and container.
    let variables = s
        .contains_key("container_versions")
        .then(|| pairs(&s, "container_versions"));
    for (container, name) in &containers {
        let variables = variables.as_deref();
        out.extend(inside(container, name, variables, &results, raw_file));
    }
    out
}

/// Adds a statement read from line `n` of the server file.
fn say(
    out: &mut Vec<Statement>,
    raw_file: &str,
    subject: &str,
    predicate: &'static str,
    object: &str,
    n: usize,
) {
    out.push(Statement {
        subject: subject.to_string(),
        predicate,
        object: object.to_string(),
        source_ref: format!("{raw_file}:{n}"),
    });
}

/// The server's own names and addresses. Loopback, link-local and bridge addresses are
/// the same on unrelated servers and are left out: they would join them into one.
/// A name printed twice, as `uname -n` and `hostname -f` often are, is kept once by the
/// lifecycle, which promotes one of the repeated statements. The status of `hostname -f`
/// decides nothing: it fails for good on a healthy server whose name has no domain.
fn own_names(machine: &str, s: &Sections, results: &Results, raw_file: &str) -> Outcome {
    let mut st: Vec<Statement> = Vec::new();
    for (n, line) in s.get("names").map(Vec::as_slice).unwrap_or_default() {
        let line = line.trim();
        if !line.is_empty() {
            say(&mut st, raw_file, machine, "known_as", line, *n);
        }
    }
    let addresses = pairs(s, "addresses");
    for (n, interface, address) in &addresses {
        if let Some(address) = own_address(interface, address) {
            say(&mut st, raw_file, machine, "known_as", &address, *n);
        }
    }
    // A server is reached at an address, so a list with none beyond loopback is not whole.
    let listed = |a: &(_, _, &str)| ip(a.2).is_some_and(|ip| !ip.is_loopback());
    let unlisted = (!addresses.iter().any(listed)).then(|| {
        let why = "the server's addresses could not be listed".to_string();
        (Cause::NotGiven, why, Unknown::Addresses)
    });
    let addresses = results.failed("addresses", "ip addr", Unknown::Addresses);
    let names = results.failed("uname_n", "uname -n", Unknown::Names);
    let misses = names.into_iter().chain(addresses.or(unlisted));
    reading(machine, IDENTITY, misses, st)
}

/// Package managers there that this build has no reader for.
fn lacks(unread: &[&str]) -> Vec<Lack> {
    unread
        .iter()
        .map(|m| Lack::new(PACKAGE_MANAGER, Some(m)))
        .collect()
}

/// All that is said of the server's snaps.
fn snaps(machine: &str) -> Unknown {
    Unknown::Under(vec![format!("component:{machine}/snap/")])
}

/// What is not read when dpkg's list failed.
fn dpkg_failed(machine: &str, results: &Results) -> Option<Miss> {
    let debs = Unknown::Under(vec![format!("component:{machine}/deb/")]);
    results.failed("dpkg", "dpkg-query -W", debs)
}

/// Packages of another manager next to dpkg are not read: what is read is not all there
/// is. What dpkg and snap list is, so a package they list no more goes.
fn others(unread: &[&str], without: Vec<String>) -> Option<Miss> {
    let others = unread.join(", ");
    let why = format!("only dpkg is read; packages of {others} are not");
    (!unread.is_empty()).then_some((Cause::NoReader, why, Unknown::Under(without)))
}

/// The readings of a server whose system packages cannot be read, with why; `None` when dpkg gave
/// a list, or failed, which the reading of each kind then says.
fn packages_not_read(
    machine: &str,
    results: &Results,
    dpkg: &[Deb],
    unread: &[&str],
    no_reader: bool,
) -> Option<Vec<Outcome>> {
    let (gap, reason) = if no_reader && unread.is_empty() {
        let lack = vec![Lack::new(OTHER_MANAGER, None)];
        (
            Gap {
                cause: Some(Cause::NoReader),
                lacks: lack,
                ..Gap::default()
            },
            "the server has none of the package managers the probe looks for".to_string(),
        )
    } else if no_reader {
        (
            Gap {
                cause: Some(Cause::NoReader),
                lacks: lacks(unread),
                ..Gap::default()
            },
            format!(
                "the program has no reader for the package manager this server uses: {}",
                unread.join(", ")
            ),
        )
    } else if dpkg.is_empty() && dpkg_failed(machine, results).is_none() {
        // An empty list is a missing dpkg, not a server with nothing installed.
        (
            Gap::of(Cause::NotGiven),
            "the package list is empty".to_string(),
        )
    } else {
        return None;
    };
    let mut out = Vec::new();
    for kind in [PACKAGES, SOURCES, KERNEL_PACKAGE] {
        // A server without dpkg has none of its packages, whatever it has of another's.
        let unknown = (no_reader && results.absent("dpkg")).then(|| {
            let system = Unknown::Says(&["runs_os", "runs_kernel"]);
            let snaps = (!results.absent("snap")).then(|| snaps(machine));
            [system].into_iter().chain(snaps).collect()
        });
        out.push(Outcome {
            unknown,
            gap: gap.clone(),
            ..not_read(machine, kind, Cause::Failed, &reason)
        });
    }
    Some(out)
}

/// The system packages dpkg and snap list, with the system itself.
fn packages(
    machine: &str,
    s: &Sections,
    results: &Results,
    raw_file: &str,
    dpkg: &[Deb],
    unread: &[&str],
) -> Outcome {
    let mut st = Vec::new();
    if let Some((n, os)) = first_line(s, "os") {
        say(&mut st, raw_file, machine, "runs_os", os, n);
    }
    if let Some((n, kernel)) = first_line(s, "kernel") {
        say(&mut st, raw_file, machine, "runs_kernel", kernel, n);
    }
    let snap = pairs(s, "snap");
    let rows = dpkg
        .iter()
        .map(|d| ("deb", d.n, d.name, d.version))
        .chain(snap.iter().map(|(n, a, b)| ("snap", *n, *a, *b)));
    for (ecosystem, n, name, version) in rows {
        let component = format!("component:{machine}/{ecosystem}/{name}");
        say(&mut st, raw_file, &component, "part_of", machine, n);
        say(&mut st, raw_file, &component, "has_version", version, n);
    }
    let os = Unknown::Says(&["runs_os"]);
    let misses = [
        results.failed("os_release", "cat /etc/os-release", os),
        results.failed("uname_r", "uname -r", Unknown::Says(&["runs_kernel"])),
        dpkg_failed(machine, results),
        results.failed("snap", "snap list", snaps(machine)),
        others(unread, Vec::new()),
    ];
    let mut packages = reading(machine, PACKAGES, misses.into_iter().flatten(), st);
    packages.gap.lacks = lacks(unread);
    packages
}

/// The sources dpkg's packages were built from.
fn package_sources(
    machine: &str,
    results: &Results,
    raw_file: &str,
    dpkg: &[Deb],
    unread: &[&str],
) -> Outcome {
    let mut st = Vec::new();
    for d in dpkg {
        if let Some((source, version)) = d.source {
            let component = format!("component:{machine}/deb/{}", d.name);
            say(
                &mut st,
                raw_file,
                &component,
                "built_from",
                &format!("{source} {version}"),
                d.n,
            );
        }
    }
    let without: Vec<String> = (dpkg.iter().filter(|d| d.source.is_none()))
        .map(|d| format!("component:{machine}/deb/{}", d.name))
        .collect();
    let none = (!without.is_empty()).then(|| {
        let why = format!("{} of the packages give no source", without.len());
        (Cause::NotGiven, why, Unknown::Under(without.clone()))
    });
    // Packages of a manager without a reader are worse than packages dpkg gives no
    // source for, and only the worse is said.
    let miss = dpkg_failed(machine, results)
        .or(others(unread, without))
        .or(none);
    let mut sources = reading(machine, SOURCES, miss, st);
    if sources.completeness == "none" && !dpkg.is_empty() {
        sources.completeness = "partial";
    }
    sources.gap.lacks = lacks(unread);
    sources
}

/// The package that owns the running kernel, as dpkg says.
fn kernel_owner(machine: &str, s: &Sections, results: &Results, raw_file: &str) -> Outcome {
    let mut st = Vec::new();
    for (n, package) in kernel_packages(s) {
        say(
            &mut st,
            raw_file,
            machine,
            "runs_kernel_package",
            package,
            n,
        );
    }
    // Status 1 says that no package owns the kernel. Without its name nothing was asked.
    let owner = || Unknown::Says(&["runs_kernel_package"]);
    let asked = results.failed("kernel_package", "dpkg-query -S", owner());
    let asked = asked.filter(|_| results.0.get("kernel_package") != Some(&"1"));
    let miss = results.failed("uname_r", "uname -r", owner()).or(asked);
    reading(machine, KERNEL_PACKAGE, miss, st)
}

/// The containers docker lists, and each one's id and name. Docker that is not installed has
/// nothing to list: that is a full read.
fn container_list<'a>(
    machine: &str,
    s: &Sections<'a>,
    results: &Results,
    raw_file: &str,
) -> (Outcome, Vec<(String, &'a str)>) {
    let access = first_line(s, "docker_access").map(|(_, a)| a);
    let there = Unknown::Under(vec![format!("container:{machine}/")]);
    let listing = results.failed("docker_ps", "docker ps", there);
    let mut containers = Vec::new();
    let listed = match access {
        None => not_read(
            machine,
            CONTAINERS,
            Cause::NotGiven,
            "the sweep has no docker section",
        ),
        // Docker refused the probe: it tried and could not.
        Some(REFUSED) => not_read(machine, CONTAINERS, Cause::Failed, NO_RIGHTS),
        Some(NOT_INSTALLED) if listing.is_none() => full(machine, CONTAINERS, Vec::new()),
        Some(_) if !s.contains_key("docker_ps") => not_read(
            machine,
            CONTAINERS,
            Cause::NotGiven,
            "the sweep has no container list",
        ),
        Some(_) => {
            let mut st = Vec::new();
            for (n, line) in s.get("docker_ps").map(Vec::as_slice).unwrap_or_default() {
                let mut cols = line.split('\t').map(str::trim);
                let (Some(image), Some(name)) = (cols.next(), cols.next()) else {
                    continue;
                };
                if image.is_empty() || name.is_empty() {
                    continue;
                }
                let container = format!("container:{machine}/{name}");
                say(&mut st, raw_file, &container, "located_on", machine, *n);
                say(&mut st, raw_file, &container, "runs_image", image, *n);
                containers.push((container, name));
            }
            reading(machine, CONTAINERS, listing, st)
        }
    };
    (listed, containers)
}

/// What is inside one running container: its version variables, and its contents as a whole.
fn inside(
    container: &str,
    name: &str,
    variables: Option<&[(usize, &str, &str)]>,
    results: &Results,
    raw_file: &str,
) -> [Outcome; 2] {
    let versions = match variables {
        None => not_read(
            container,
            VARIABLES,
            Cause::NotGiven,
            "the sweep has no version variables",
        ),
        Some(rows) => {
            let mut st = Vec::new();
            for (n, _, var) in rows.iter().filter(|r| r.1.trim_start_matches('/') == name) {
                let Some((key, value)) = var.split_once('=') else {
                    continue;
                };
                let component = key.strip_suffix("_VERSION").unwrap_or("").to_lowercase();
                if component.is_empty() || value.trim().is_empty() {
                    continue;
                }
                let component = format!("component:{container}/container-env/{component}");
                say(&mut st, raw_file, &component, "part_of", container, *n);
                say(
                    &mut st,
                    raw_file,
                    &component,
                    "has_version",
                    value.trim(),
                    *n,
                );
            }
            // One status for all containers: any of them may be the one not read.
            let inside = Unknown::Under(vec![format!("component:{container}/")]);
            let miss = results.failed("docker_inspect", "docker inspect", inside);
            reading(container, VARIABLES, miss, st)
        }
    };
    let contents = Outcome {
        scope: container.to_string(),
        kind: CONTENTS,
        completeness: "partial",
        reason: Some(CONTENTS_PARTIAL.to_string()),
        gap: Gap {
            cause: Some(Cause::NoReader),
            lacks: vec![Lack::new(CONTAINER_CONTENTS, None)],
            ..Gap::default()
        },
        statements: Vec::new(),
        unknown: None,
    };
    [versions, contents]
}

/// One package dpkg lists as present.
struct Deb<'a> {
    n: usize,
    name: &'a str,
    version: &'a str,
    /// The source package and version, `None` when dpkg did not give them.
    source: Option<(&'a str, &'a str)>,
}

/// The packages whose files are on the server. dpkg also lists a package that was removed
/// and not purged, with only its configuration files left, and one it knows as not
/// installed; neither is a component.
fn debs<'a>(s: &Sections<'a>) -> Vec<Deb<'a>> {
    let rows = s.get(DPKG).map(Vec::as_slice).unwrap_or_default();
    rows.iter()
        .filter_map(|(n, line)| {
            let mut cols = line.split('\t').map(str::trim);
            let (status, name, version) = (cols.next()?, cols.next()?, cols.next()?);
            let (source, source_version) = (cols.next(), cols.next());
            // The second letter of `${db:Status-Abbrev}` is the package's state.
            let gone = matches!(status.chars().nth(1), Some('n' | 'c'));
            if gone || name.is_empty() || version.is_empty() {
                return None;
            }
            let source = match (source, source_version) {
                (Some(p), Some(v)) if !p.is_empty() && !v.is_empty() => Some((p, v)),
                _ => None,
            };
            Some(Deb {
                n: *n,
                name,
                version,
                source,
            })
        })
        .collect()
}

/// The packages `dpkg-query -S` says own the running kernel: `<package>, <package>: <path>`.
fn kernel_packages<'a>(s: &Sections<'a>) -> Vec<(usize, &'a str)> {
    let rows = s
        .get("kernel_package")
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut out = Vec::new();
    for (n, line) in rows {
        let Some((packages, _)) = line.split_once(": ") else {
            continue;
        };
        // A package name has no blanks; a diversion line, `diversion by <package> from:`,
        // has them and names no owner.
        for package in packages.split(',').map(str::trim) {
            if !package.is_empty() && !package.contains(char::is_whitespace) {
                out.push((*n, package));
            }
        }
    }
    out
}

/// The release as `<ID> <VERSION_ID>`, and the code name when the system gives one. A
/// system that does not give both is a reading that read nothing, never a guess.
///
/// The probe unquotes a value only when it is one quoted word. A value it left holding a
/// quote, as with text after the closing quote, or holding a blank, which an unquoted shell
/// value cannot, was not read the way the shell reads it: it is taken as not given.
fn release(machine: &str, s: &Sections, results: &Results, raw_file: &str) -> Outcome {
    let fields = pairs(s, "os_release");
    let plain = |v: &str| !v.contains(['"', '\'']) && !v.contains(char::is_whitespace);
    let field = |key: &str| {
        fields
            .iter()
            .find(|(_, k, _)| *k == key)
            .filter(|r| plain(r.2))
            .map(|r| (r.0, r.2))
    };
    let (id, version, codename) = (field("ID"), field("VERSION_ID"), field("VERSION_CODENAME"));
    let unknown = Unknown::Says(&["runs_release", "release_codename"]);
    let failed = results.failed("os_release", "cat /etc/os-release", unknown);
    let (Some((_, id)), Some((n, version))) = (id, version) else {
        if failed.is_some() {
            return reading(machine, RELEASE, failed, Vec::new());
        }
        let missing: Vec<&str> = [("ID", id), ("VERSION_ID", version)]
            .into_iter()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k)
            .collect();
        return not_read(
            machine,
            RELEASE,
            Cause::NotGiven,
            &format!("the system does not give {}", missing.join(" or ")),
        );
    };
    let say = |predicate, object: String, n: usize| Statement {
        subject: machine.to_string(),
        predicate,
        object,
        source_ref: format!("{raw_file}:{n}"),
    };
    let mut st = vec![say("runs_release", format!("{id} {version}"), n)];
    if let Some((n, codename)) = codename {
        st.push(say("release_codename", codename.to_string(), n));
    }
    reading(machine, RELEASE, failed, st)
}

/// An address the server has on one of its interfaces, in its canonical form, or
/// `None` when it names no one machine: loopback, link-local, or the address of a
/// container bridge.
fn own_address(interface: &str, address: &str) -> Option<String> {
    if BRIDGES.iter().any(|b| interface.starts_with(b)) {
        return None;
    }
    let ip = ip(address)?;
    let local = match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    };
    (!local).then(|| ip.to_string())
}

/// An address as the probe prints it, with its prefix length or its zone, in its canonical form.
fn ip(address: &str) -> Option<std::net::IpAddr> {
    let address = address.split(['/', '%']).next().unwrap_or(address);
    Some(address.parse::<std::net::IpAddr>().ok()?.to_canonical())
}

/// The readings of a file that could not be read at all.
pub fn unreadable(machine: &str) -> Vec<Outcome> {
    nothing_read(machine, "the file of this server could not be read")
}

/// The readings of a server with no complete file whose latest visit failed: why, the visit's
/// reason after these words.
pub const VISIT_FAILED: &str = "the latest visit failed: ";

pub fn visit_failed(machine: &str, reason: &str) -> Vec<Outcome> {
    nothing_read(machine, &format!("{VISIT_FAILED}{reason}"))
}

/// The readings of a server whose file could not be read or whose visit failed: the reader
/// tried and could not.
fn nothing_read(machine: &str, reason: &str) -> Vec<Outcome> {
    [PACKAGES, SOURCES, KERNEL_PACKAGE, RELEASE, CONTAINERS]
        .into_iter()
        .map(|kind| not_read(machine, kind, Cause::Failed, reason))
        .collect()
}

/// The latest visit: full when it left a complete reading, else none with why it failed.
pub fn visit(machine: &str, failed: Option<&str>) -> Outcome {
    match failed {
        Some(reason) => not_read(machine, VISIT, Cause::Failed, reason),
        None => full(machine, VISIT, Vec::new()),
    }
}

fn not_read(scope: &str, kind: &'static str, cause: Cause, reason: &str) -> Outcome {
    Outcome {
        scope: scope.to_string(),
        kind,
        completeness: "none",
        reason: Some(reason.to_string()),
        gap: Gap::of(cause),
        statements: Vec::new(),
        unknown: None,
    }
}

/// Full with no misses, else partial when it still read something, and none when it did not.
fn reading(
    scope: &str,
    kind: &'static str,
    misses: impl IntoIterator<Item = Miss>,
    statements: Vec<Statement>,
) -> Outcome {
    let misses: Vec<Miss> = misses.into_iter().collect();
    let Some(cause) = Cause::worst(misses.iter().map(|m| m.0)) else {
        return full(scope, kind, statements);
    };
    let why: Vec<&str> = misses.iter().map(|m| m.1.as_str()).collect();
    let nothing = not_read(scope, kind, cause, &why.join("; "));
    if statements.is_empty() {
        return nothing;
    }
    Outcome {
        completeness: "partial",
        unknown: Some(misses.into_iter().map(|m| m.2).collect()),
        statements,
        ..nothing
    }
}

fn full(scope: &str, kind: &'static str, statements: Vec<Statement>) -> Outcome {
    Outcome {
        scope: scope.to_string(),
        kind,
        completeness: "full",
        reason: None,
        gap: Gap::default(),
        statements,
        unknown: Some(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Failure, own_address};

    #[test]
    fn an_address_a_server_gives_itself_is_judged_in_its_canonical_form() {
        // Loopback and link-local addresses are on every server; written as IPv4 mapped into
        // IPv6 they are still those, and would join unrelated servers into one.
        assert_eq!(own_address("eth0", "::ffff:127.0.0.1/104"), None);
        assert_eq!(own_address("eth0", "::ffff:169.254.10.1"), None);
        assert_eq!(own_address("eth0", "fe80::1%eth0"), None);
        assert_eq!(own_address("eth0", "febf::1/64"), None);
        assert_eq!(
            own_address("eth0", "::FFFF:203.0.113.10/96"),
            Some("203.0.113.10".to_string())
        );
        assert_eq!(
            own_address("eth0", "fec0::1/64"),
            Some("fec0::1".to_string())
        );
    }

    #[test]
    fn a_failure_record_without_its_time_is_dated_by_the_file_and_one_without_a_reason_says_so() {
        // A record cut short by copying must still be told as a failure, not lost or dated now.
        let cut = Failure::parse("", 1_767_412_800);
        assert_eq!(cut.at, 1_767_412_800);
        assert_eq!(cut.reason, "the visit left no reason");
    }

    #[test]
    fn a_failed_visit_s_file_of_any_length_is_read_at_its_two_ends_and_its_reason_is_bounded() {
        // What ssh printed comes from the far side of the network: a file of megabytes still
        // gives its time and its last line, and a last line of megabytes gives at most
        // `FAILED_TAIL` bytes of it.
        let dir = crate::common::Scratch::new("failed-ends");
        let filler = "Warning: invented\n".repeat(200_000);
        let put = |name: &str, text: &str| {
            std::fs::write(dir.join(format!("{name}.{}", crate::sweep::FAILED)), text).unwrap()
        };
        put(
            "web-1",
            &format!("1767412800\n{filler}Host key verification failed.\n\n"),
        );
        put("db-1", &format!("1767412800\n{}\n", "y".repeat(3_000_000)));
        put("app-1", "1767412800\nPermission denied (publickey).\n");
        let web = super::failure(&dir, "web-1").unwrap();
        assert_eq!(
            (web.at, web.reason.as_str()),
            (1_767_412_800, "Host key verification failed.")
        );
        let db = super::failure(&dir, "db-1").unwrap();
        assert_eq!(db.at, 1_767_412_800);
        assert!(
            db.reason.len() <= super::FAILED_TAIL as usize && db.reason.starts_with('y'),
            "{}",
            db.reason.len()
        );
        let app = super::failure(&dir, "app-1").unwrap();
        assert_eq!(app.reason, "Permission denied (publickey).");
        // Blank space after the reason, lines of it or spaces on its line, is passed over, so
        // the reason and the advice it brings are still read.
        let phrase = "Host key verification failed.";
        put(
            "web-2",
            &format!("1767412800\n{filler}{phrase}\n{}", "\n".repeat(10_000)),
        );
        put(
            "web-3",
            &format!("1767412800\n{phrase}{}\n", " ".repeat(10_000)),
        );
        put(
            "web-4",
            &format!("1767412800\n{phrase}{}", " \n".repeat(3_000)),
        );
        for name in ["web-2", "web-3", "web-4"] {
            assert_eq!(super::failure(&dir, name).unwrap().reason, phrase, "{name}");
        }
    }
}
