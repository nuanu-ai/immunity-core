//! What a reading names a thing it read or did not read by: a path, or one selected part of it;
//! it also reads the place, or a package's name, out of an id.

use std::path::Path;

/// A physical path, or one selected part of it. Only the public name combines the two.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unit {
    pub path: String,
    pub part: String,
}

impl Unit {
    pub fn whole(path: impl Into<String>) -> Self {
        let path = path.into();
        let path = if path == "/" {
            "/"
        } else {
            path.trim_end_matches('/')
        };
        Self {
            path: if path.is_empty() {
                ".".to_string()
            } else {
                path.to_string()
            },
            part: String::new(),
        }
    }

    pub fn part(path: impl Into<String>, pointer: impl Into<String>) -> Self {
        Self {
            part: pointer.into(),
            ..Self::whole(path)
        }
    }

    /// Whether a failure of this unit leaves the observed unit unknown.
    pub fn hides(&self, observed: &Self) -> bool {
        if self.part.is_empty() {
            under(&observed.path, &self.path)
        } else {
            self == observed
        }
    }
}

impl std::fmt::Display for Unit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.path)?;
        if !self.part.is_empty() {
            write!(f, "#{}", self.part)?;
        }
        Ok(())
    }
}

/// Whether `path` is the unit `unit` or inside it.
pub fn under(path: &str, unit: &str) -> bool {
    if unit == "." {
        return !path.starts_with('/');
    }
    path == unit
        || path
            .strip_prefix(unit)
            .is_some_and(|rest| rest.starts_with('/'))
        || (unit == "/" && path.starts_with('/'))
}

/// The path as ids name it: relative to the home folder when it is inside it.
pub fn rel(home: &Path, path: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(p) if p.as_os_str().is_empty() => ".".to_string(),
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(_) => path.to_string_lossy().into_owned(),
    }
}

/// The machine and the path an id of a checkout or a file names.
pub fn place_of(id: &str) -> Option<(&str, &str)> {
    ["checkout:", "file:"]
        .iter()
        .find_map(|p| id.strip_prefix(p))
        .and_then(|rest| rest.split_once('/'))
}

/// Ecosystem and name of a component on or in `place`, from `component:<place>/<ecosystem>/<name>`;
/// no ecosystem and the whole id for anything else. A project's place and a name (`@scope/name`, a
/// Go module's path, a Homebrew tap's `<user>/<tap>/<name>`) both hold slashes, so an id does not
/// say by itself where the place ends: the caller gives the place, an entity id. A machine's id
/// holds no slash, so a component on a machine is told without it.
pub fn component_name<'a>(id: &'a str, place: Option<&str>) -> (&'a str, &'a str) {
    let inside = |rest: &'a str| {
        (place.and_then(|p| rest.strip_prefix(p)?.strip_prefix('/')))
            .or_else(|| Some(rest.strip_prefix("machine:")?.split_once('/')?.1))
    };
    (id.strip_prefix("component:").and_then(inside))
        .and_then(|named| named.split_once('/'))
        .unwrap_or(("", id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_hides_only_itself_while_a_file_failure_hides_every_part() {
        let file = Unit::whole("dev/demo#/package.json");
        let part = Unit::part(&file.path, "/scripts/install");
        let same_name = Unit::whole(part.to_string());
        let neighbor = Unit::part(&file.path, "/scripts/prepare");
        assert!(file.hides(&part));
        assert!(part.hides(&part));
        assert!(!part.hides(&same_name));
        assert!(!part.hides(&neighbor));
        assert!(!file.hides(&same_name));
        assert!(Unit::whole("dev/demo#").hides(&part));
        assert!(Unit::whole("/").hides(&Unit::whole("/etc/pam.d/login#2")));
    }
    #[test]
    fn a_package_is_named_whole_by_its_ecosystem_and_name() {
        let shop = Some("checkout:machine:mac/dev/shop");
        let under_brew = Some("checkout:machine:mac/dev/brew/shop");
        let under_go = Some("checkout:machine:mac/Go/shop");
        let mac = Some("machine:mac");
        for (place, id, want) in [
            (
                shop,
                "checkout:machine:mac/dev/shop/npm/quill",
                ("npm", "quill"),
            ),
            (
                shop,
                "checkout:machine:mac/dev/shop/npm/@scope/quill",
                ("npm", "@scope/quill"),
            ),
            (
                shop,
                "checkout:machine:mac/dev/shop/Go/github.com/invented/quill",
                ("Go", "github.com/invented/quill"),
            ),
            // A folder of the place named as an ecosystem is no ecosystem.
            (
                under_brew,
                "checkout:machine:mac/dev/brew/shop/npm/quill",
                ("npm", "quill"),
            ),
            (
                under_go,
                "checkout:machine:mac/Go/shop/Go/invented.example/quill",
                ("Go", "invented.example/quill"),
            ),
            (mac, "machine:mac/brew/quill", ("brew", "quill")),
            (
                mac,
                "machine:mac/brew/example/tap/quill",
                ("brew", "example/tap/quill"),
            ),
            // On a machine the place need not be given.
            (
                None,
                "machine:mac/brew-cask/example/tap/editor",
                ("brew-cask", "example/tap/editor"),
            ),
        ] {
            assert_eq!(
                component_name(&format!("component:{id}"), place),
                want,
                "{id}"
            );
        }
        // Not a component, or one whose place is not told: the whole id, never a guess.
        for (place, id) in [
            (shop, "file:machine:mac/dev/shop/a"),
            (None, "component:checkout:machine:mac/dev/shop/npm/quill"),
            (
                shop,
                "component:checkout:machine:mac/dev/shop-old/npm/quill",
            ),
            (None, "component:machine:mac/quill"),
        ] {
            assert_eq!(component_name(id, place), ("", id), "{id}");
        }
    }
}
