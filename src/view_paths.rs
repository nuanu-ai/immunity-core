//! Where `immunity view` puts its pages of details, and the sections of the summary page that
//! `immunity status` hands out by anchor and path.

/// The folder next to the summary page that holds the pages of details.
pub const DETAILS: &str = "view";

/// The page of every published rule this build ships, by file name in that folder.
pub const RULES: &str = "rules";
/// The heading of the page of threat data, which the tile leading to it is named by.
pub(crate) const THREAT_DATA_TITLE: &str = "Threat data";

/// The anchor of the summary's section for what this version does not read here.
pub const NOT_READ_HERE: &str = "not-read-here";

/// The sections of the summary something outside the page may ask for, by anchor and
/// title. Each has a page of its own that only sends the browser on to it, because macOS
/// can lose the `#section` of a file URL when it hands one to the browser.
pub const SECTIONS: [(&str, &str); 6] = [
    ("watched-here", "What is read"),
    (
        "vulnerabilities",
        "Known vulnerabilities in packages your projects use",
    ),
    ("not-read", "Could not be read"),
    (NOT_READ_HERE, "What this version does not read here"),
    ("answered", "Answered"),
    ("as-it-happens", "As it happens"),
];

/// Where a section's own page is, relative to the store's folder.
pub fn section_file(anchor: &str) -> String {
    format!("{DETAILS}/section-{anchor}.html")
}

/// The files of the sections for a store, as anchor and absolute path: what
/// `immunity status --json` names so that nothing outside builds these paths.
pub fn section_files(store: &std::path::Path) -> Vec<(&'static str, std::path::PathBuf)> {
    let folder = store.parent().unwrap_or(std::path::Path::new("."));
    SECTIONS
        .iter()
        .map(|(anchor, _)| (*anchor, folder.join(section_file(anchor))))
        .collect()
}
