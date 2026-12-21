//! In-memory build configuration generated from an archive.
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Recipe {
    pub package: PackageInfo,
    pub source: Source,
    pub build: Build,
    pub install: Install,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageInfo {
    pub name: String,
    pub version: String,
    // Prose only: excluded from the recipe hash.
    #[serde(default, skip_serializing)]
    pub description: String,
    #[serde(default)]
    pub depends: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Source {
    /// "source" builds from an archive, "binary" installs a prebuilt package.
    #[serde(default = "default_kind")]
    pub kind: String,
    /// Archive file name used to match an install path to this recipe.
    pub file: String,
    pub sha256: String,
    /// Directory name inside the archive; auto-detected when empty.
    #[serde(default)]
    pub dir: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Build {
    /// autotools | meson | cargo | cmake | python | go | custom
    #[serde(default = "default_system")]
    pub system: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Install {
    #[serde(default = "default_prefix")]
    pub prefix: String,
    /// Paths allowed to keep the setuid bit after install.
    #[serde(default)]
    pub setuid: Vec<String>,
    /// Paths allowed to keep the setgid bit after install.
    #[serde(default)]
    pub setgid: Vec<String>,
}

pub(crate) fn known_key(key: &str) -> bool {
    const KEYS: &[&str] = &[
        "package.name",
        "package.version",
        "package.description",
        "package.depends",
        "source.kind",
        "source.file",
        "source.sha256",
        "source.dir",
        "build.system",
        "build.args",
        "install.prefix",
        "install.setuid",
        "install.setgid",
    ];
    KEYS.contains(&key)
}

/// A group name a recipe can carry: printable, no separators, not too long.
pub(crate) fn usable_group_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.contains(':')
        && !name.chars().any(char::is_whitespace)
        && name.chars().all(|c| c.is_ascii_graphic())
}
