//! The path a file URL names, asked of CoreFoundation, which every Mac has: URLs are a format
//! someone else defines (RFC 3986), so nothing of one is decoded here. `CFURLCopyFileSystemPath`
//! is asked and not `CFURLGetFileSystemRepresentation`, which writes a name in decomposed
//! Unicode whatever form the URL gives it in.

use crate::codesign::Owned;
use std::ffi::{CStr, c_char, c_void};
use std::path::{Path, PathBuf};

type CFTypeRef = *const c_void;
type CFIndex = isize;

/// `kCFStringEncodingUTF8` and `kCFURLPOSIXPathStyle`.
const UTF8: u32 = 0x0800_0100;
const POSIX: CFIndex = 0;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFURLCreateWithBytes(
        allocator: CFTypeRef,
        bytes: *const u8,
        length: CFIndex,
        encoding: u32,
        base: CFTypeRef,
    ) -> CFTypeRef;
    fn CFURLCopyAbsoluteURL(url: CFTypeRef) -> CFTypeRef;
    fn CFURLCopyFileSystemPath(url: CFTypeRef, style: CFIndex) -> CFTypeRef;
    fn CFStringGetCString(s: CFTypeRef, buffer: *mut c_char, size: CFIndex, encoding: u32) -> u8;
}

/// The absolute path `url` names, without a closing slash and with no empty or `.` part, so that
/// one place has one path: of a file URL of this Mac, or of a
/// relative one inside `folder`, a file URL of a folder. `None` for a URL of another scheme or
/// host, a relative one with no folder or that leads out of it, one whose path keeps a `..` once
/// decoded, and one that is not UTF-8.
pub fn path(url: &str, folder: Option<&str>) -> Option<String> {
    let local = |u: &str| u.starts_with("file:///");
    if local(url) {
        return resolved(url, None);
    }
    // A scheme or a host of its own (RFC 3986, 4.2) is not relative, whatever the base.
    let first = url.split(['/', '?', '#']).next().unwrap_or_default();
    if first.contains(':') || url.starts_with("//") {
        return None;
    }
    let folder = folder.filter(|f| local(f))?;
    let inside = resolved(folder, None)? + "/";
    // A base without a closing slash would lose its last part (RFC 3986, 5.2.3).
    let base = format!("{}/", folder.trim_end_matches('/'));
    resolved(url, Some(&base)).filter(|p| p.starts_with(&inside))
}

fn resolved(url: &str, base: Option<&str>) -> Option<String> {
    let create = |text: &str, base: CFTypeRef| {
        // SAFETY: the bytes are valid for their length and copied; `base` is a live URL or null.
        // Owned: `Create`.
        Owned::take(unsafe {
            CFURLCreateWithBytes(
                std::ptr::null(),
                text.as_ptr(),
                text.len() as CFIndex,
                UTF8,
                base,
            )
        })
    };
    let base_url = match base {
        Some(b) => Some(create(b, std::ptr::null())?),
        None => None,
    };
    let url_ref = create(url, base_url.as_ref().map_or(std::ptr::null(), |b| b.0))?;
    // SAFETY: each call is given a live object; what it returns is owned (`Copy`).
    let absolute = Owned::take(unsafe { CFURLCopyAbsoluteURL(url_ref.0) })?;
    let path = Owned::take(unsafe { CFURLCopyFileSystemPath(absolute.0, POSIX) })?;
    // A decoded path is never longer than the texts it came from; one byte more for the NUL.
    let mut buffer = vec![0 as c_char; url.len() + base.map_or(0, str::len) + 1];
    // SAFETY: `path` is a live string and the buffer is valid for its length; the call writes a
    // NUL-terminated string or fails.
    let written = unsafe {
        CFStringGetCString(path.0, buffer.as_mut_ptr(), buffer.len() as CFIndex, UTF8) != 0
    };
    // SAFETY: the call succeeded, so the buffer holds a NUL-terminated string.
    written
        .then(|| unsafe { CStr::from_ptr(buffer.as_ptr()) })?
        .to_str()
        .ok()
        .filter(|p| !leads_up(p))
        .and_then(|p| {
            Path::new(p)
                .components()
                .collect::<PathBuf>()
                .into_os_string()
                .into_string()
                .ok()
        })
}

/// Whether a component of `path` is `..`: the URL parser takes out those written plainly, never
/// one that was percent-encoded.
pub fn leads_up(path: &str) -> bool {
    path.split('/').any(|c| c == "..")
}

#[cfg(test)]
mod tests {
    use super::path;

    #[test]
    fn a_file_url_names_its_path_decoded_and_any_other_url_names_none() {
        for (url, want) in [
            // The samples of `tests/answers/eslogger/btm_launch_item_add.jsonl`.
            (
                "file:///System/Applications/Calculator.app/",
                Some("/System/Applications/Calculator.app"),
            ),
            (
                "file:///Applications/Example%20Helper.app/",
                Some("/Applications/Example Helper.app"),
            ),
            // RFC 3986, 2.5: A with grave and katakana A; and a decomposed name kept as given.
            ("file:///%C3%80%E3%82%A2", Some("/\u{c0}\u{30a2}")),
            ("file:///A%CC%80", Some("/A\u{300}")),
            // 1.1.2 and 1.1.1: other schemes and another host.
            ("http://www.ietf.org/rfc/rfc2396.txt", None),
            ("urn:oasis:names:specification:docbook:dtd:xml:4.1.2", None),
            ("file://server/x", None),
            ("Contents/x.plist", None),
            ("file:///Applications/%2e%2e/Other", None),
            // One place, one path.
            ("file:///Applications//A.app", Some("/Applications/A.app")),
            ("file:////Applications/A.app//", Some("/Applications/A.app")),
            (
                "file:///Applications/%2e/A.app/",
                Some("/Applications/A.app"),
            ),
            ("file:///%FF", None),
            ("", None),
        ] {
            assert_eq!(path(url, None).as_deref(), want, "{url}");
        }
    }

    #[test]
    fn a_relative_url_names_a_path_inside_its_folder_or_none() {
        const APP: &str = "file:///Applications/Example%20Helper.app";
        let inside = |p: &str| Some(format!("/Applications/Example Helper.app/{p}"));
        for app in [APP.to_string(), format!("{APP}/")] {
            // RFC 3986, 5.4: `g/`, `./g`, `g/./h`, `g/../h`, `../g` and `//g`, and an escape.
            for (url, want) in [
                ("g/", inside("g")),
                ("./g", inside("g")),
                ("g/./h", inside("g/h")),
                ("g/../h", inside("h")),
                ("a%20b", inside("a b")),
                ("g//h", inside("g/h")),
                (".", None),
                ("../g", None),
                ("//g", None),
                ("/g", None),
                ("http://a/g", None),
                ("http://example.org/Contents/g", None),
                ("file://remote/Contents/g", None),
                ("file:g", None),
                ("//remote/g", None),
                ("%2e%2e/Other", None),
                ("Contents/%2E%2E/%2e%2e/Other", None),
                ("a..b/..c", inside("a..b/..c")),
            ] {
                assert_eq!(path(url, Some(&app)), want, "{url} in {app}");
            }
        }
        assert_eq!(path("g", Some("http://a/b/c/")), None);
    }
}
