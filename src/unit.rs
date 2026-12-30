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

/// Place, ecosystem and name from `component:<place>/<ecosystem>/<name>`. The place is
/// an entity id and may hold slashes; a scoped npm name (`@scope/name`) holds one too, and
/// a Homebrew name from a tap other than core, `<user>/<tap>/<name>`, holds two.
fn split_component(id: &str) -> Option<(&str, &str, &str)> {
    let rest = id.strip_prefix("component:")?;
    let (head, name) = rest.rsplit_once('/')?;
    let (place, ecosystem) = head.rsplit_once('/')?;
    let whole = |place: &'_ str, ecosystem: &'_ str| &rest[place.len() + ecosystem.len() + 2..];
    if ecosystem.starts_with('@') {
        let (place, ecosystem) = place.rsplit_once('/')?;
        return Some((place, ecosystem, whole(place, ecosystem)));
    }
    if let Some((tapped, _user)) = place.rsplit_once('/')
        && let Some((place, ecosystem)) = tapped.rsplit_once('/')
        && matches!(ecosystem, "brew" | "brew-cask")
    {
        return Some((place, ecosystem, whole(place, ecosystem)));
    }
    Some((place, ecosystem, name))
}

/// Ecosystem and name of a component, or no ecosystem and the whole id for anything else.
pub fn component_name(id: &str) -> (&str, &str) {
    split_component(id).map_or(("", id), |(_, ecosystem, name)| (ecosystem, name))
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
}
