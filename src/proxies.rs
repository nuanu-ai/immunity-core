//! The proxies set in this Mac's network settings, as macOS keeps them for each network service
//! in `FILE`, which every account can read. What is on is said by the `Enable` value of its kind:
//! turned off, a server or a URL stays in the file.
//!
//! A proxy that is on is one entry of the file, `<file>#/<kind>/<digest>`, of the service, the
//! server and port or the URL: another of any of them is another entry, so an answer to a finding
//! about one covers no other. The id holds the digest and not the text, which anyone who can
//! change the setting wrote; the text is in the entry's content alone (`Content::Proxy`).

use crate::contract::v1::{ProxyKind, ProxySet};
use crate::plist::{self, Text};
use crate::secrets::{self, Piece};
use crate::watched::{Content, Parts};

pub const FILE: &str = "Library/Preferences/SystemConfiguration/preferences.plist";

/// Each kind of proxy: how its keys in the file begin, and its name in System Settings.
const KINDS: [(&str, ProxyKind, &str); 5] = [
    (PARTS[0], ProxyKind::Web, "Web proxy (HTTP)"),
    (PARTS[1], ProxyKind::SecureWeb, "Secure web proxy (HTTPS)"),
    (PARTS[2], ProxyKind::Socks, "SOCKS proxy"),
    (
        PARTS[3],
        ProxyKind::ConfigurationUrl,
        "Automatic proxy configuration",
    ),
    (PARTS[4], ProxyKind::Discovery, "Auto proxy discovery"),
];
/// The part of the file each kind is, which a failure to read one names.
pub const PARTS: &[&str] = &[
    "HTTP",
    "HTTPS",
    "SOCKS",
    "ProxyAutoConfig",
    "ProxyAutoDiscovery",
];
const NAME: &str = "UserDefinedName";
const KEYS: [&str; 12] = [
    "HTTPEnable",
    "HTTPProxy",
    "HTTPPort",
    "HTTPSEnable",
    "HTTPSProxy",
    "HTTPSPort",
    "SOCKSEnable",
    "SOCKSProxy",
    "SOCKSPort",
    "ProxyAutoConfigEnable",
    "ProxyAutoConfigURLString",
    "ProxyAutoDiscoveryEnable",
];

const NOT_ON_OR_OFF: &str = "whether a proxy is on is neither 0 nor 1";
const NOT_SAID: &str = "a proxy that is on, and its server, port or URL cannot be read";

/// The proxies that are on, each an entry by its part of the file. A kind one service holds in a
/// form this does not know is a part that failed; a file with no network services in it is one
/// that was not read.
pub fn read(bytes: &[u8], _: &[&'static str]) -> Result<Parts, &'static str> {
    let services = plist::inside(bytes, "NetworkServices", &[NAME], "Proxies", &KEYS)?;
    let mut out = Parts::new();
    for service in &services {
        for (part, kind, _) in KINDS {
            match on(service, part, kind) {
                Ok(None) => {}
                Ok(Some(set)) => {
                    let value = (&service.key, &set.server_text, set.port, &set.url_text);
                    let digest = crate::sha256::hex(json(&value).as_bytes());
                    let kept = ProxySet {
                        service_text: set.service_text.as_deref().map(without_secrets),
                        server_text: set.server_text.as_deref().map(without_secrets),
                        url_text: set.url_text.as_deref().map(without_secrets),
                        ..set
                    };
                    let content = Content::Proxy(json(&kept));
                    out.push((format!("{part}/{digest}"), Ok(content)));
                }
                Err(why) => out.push((part.to_string(), Err(why))),
            }
        }
    }
    Ok(out)
}

fn json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).expect("text and numbers are JSON")
}

/// The proxy of one kind a service has on, as the file says it.
fn on(
    service: &plist::Inside,
    part: &str,
    kind: ProxyKind,
) -> Result<Option<ProxySet>, &'static str> {
    let at = |end: &str| {
        let mut held = service.inner.iter();
        held.find(|(key, _)| key.strip_prefix(part) == Some(end))
            .map(|(_, text)| text)
    };
    match at("Enable") {
        None => return Ok(None),
        Some(Text::Number(n)) if n == "0" => return Ok(None),
        Some(Text::Number(n)) if n == "1" => {}
        Some(_) => return Err(NOT_ON_OR_OFF),
    }
    let text = |end| match at(end) {
        Some(Text::One(s)) => Ok(Some(s.clone())),
        _ => Err(NOT_SAID),
    };
    let mut set = ProxySet {
        kind: kind as i32,
        service_text: service.own.iter().find_map(|(_, name)| match name {
            Text::One(s) => Some(s.clone()),
            _ => None,
        }),
        ..ProxySet::default()
    };
    match kind {
        ProxyKind::Discovery => {}
        ProxyKind::ConfigurationUrl => set.url_text = text("URLString")?,
        _ => {
            set.server_text = text("Proxy")?;
            set.port = match at("Port") {
                None => None,
                Some(Text::Number(n)) => Some(n.parse().map_err(|_| NOT_SAID)?),
                Some(_) => return Err(NOT_SAID),
            };
        }
    }
    Ok(Some(set))
}

/// A text of the settings with every secret in it, such as the password of a URL, as `***`.
fn without_secrets(text: &str) -> String {
    let piece = |p| match p {
        Piece::Text(s) | Piece::Quoted(s) => s,
        Piece::Cut { .. } => "***".to_string(),
    };
    secrets::Text::source(text)
        .0
        .into_iter()
        .map(piece)
        .collect()
}

/// The proxy a `has_content` literal holds, its texts as they were read.
pub fn of_content(literal: &str) -> Option<ProxySet> {
    serde_json::from_str(literal.strip_prefix(crate::watched::PROXY_SET)?).ok()
}

/// The name in System Settings of a kind of proxy.
pub fn kind_name(kind: i32) -> &'static str {
    let found = KINDS.iter().find(|(_, k, _)| *k as i32 == kind);
    found.map_or("Proxy", |(.., name)| name)
}

/// The same of the kind an absolute path is an entry or a part of.
pub fn name_of(path: &str) -> Option<&'static str> {
    let part = path
        .strip_prefix('/')?
        .strip_prefix(FILE)?
        .strip_prefix("#/")?;
    let part = part.split('/').next();
    KINDS
        .iter()
        .find(|(p, ..)| Some(*p) == part)
        .map(|(.., name)| *name)
}

/// The proxy in one line: its service, its kind, and its server and port or its URL. It holds
/// text from the settings, so it goes only where a name from the Mac goes.
pub fn line(p: &ProxySet) -> String {
    let service = (p.service_text.as_ref()).map_or(String::new(), |s| format!("{s}: "));
    let port = p.port.map_or(String::new(), |n| format!(":{n}"));
    let to = (p.server_text.as_ref().or(p.url_text.as_ref())).map(|s| format!(", {s}{port}"));
    format!("{service}{}{}", kind_name(p.kind), to.unwrap_or_default())
}
