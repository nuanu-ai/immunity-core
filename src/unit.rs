//! What a reading names a thing it read or did not read by: a path, or one selected part of it;
//! it also reads the place out of an id.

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

    /// Whether a failure of this unit leaves the observed unit unknown: itself, or one inside it.
    pub fn hides(&self, observed: &Self) -> bool {
        if self.part.is_empty() {
            under(&observed.path, &self.path)
        } else {
            let within = |rest: &str| rest.is_empty() || rest.starts_with('/');
            self.path == observed.path
                && (observed.part.strip_prefix(&self.part)).is_some_and(within)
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

/// The machine and the path an id of a checkout or a file names.
pub fn place_of(id: &str) -> Option<(&str, &str)> {
    ["checkout:", "file:"]
        .iter()
        .find_map(|p| id.strip_prefix(p))
        .and_then(|rest| rest.split_once('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_hides_only_itself_and_what_is_in_it_while_a_file_failure_hides_every_part() {
        let file = Unit::whole("dev/demo#/package.json");
        let part = Unit::part(&file.path, "/scripts/install");
        let same_name = Unit::whole(part.to_string());
        let neighbor = Unit::part(&file.path, "/scripts/prepare");
        assert!(file.hides(&part));
        assert!(part.hides(&part));
        assert!(part.hides(&Unit::part(&file.path, "/scripts/install/one")));
        assert!(!part.hides(&Unit::part(&file.path, "/scripts/installed")));
        assert!(!part.hides(&same_name));
        assert!(!part.hides(&neighbor));
        assert!(!file.hides(&same_name));
        assert!(Unit::whole("dev/demo#").hides(&part));
        assert!(Unit::whole("/").hides(&Unit::whole("/etc/pam.d/login#2")));
    }
}
