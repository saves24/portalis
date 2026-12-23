use anyhow::{bail, Result};
use std::path::Path;

use super::ARCHIVE_SUFFIXES;

pub(super) fn source_marker(relative: &str) -> Option<&'static str> {
    let path = relative.trim_start_matches("./").trim_start_matches('/');
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() > 2 {
        return None;
    }
    match *parts.last()? {
        "configure" => Some("configure"),
        "configure.ac" => Some("configure.ac"),
        "meson.build" => Some("meson.build"),
        "Cargo.toml" => Some("Cargo.toml"),
        "Makefile" | "makefile" | "GNUmakefile" | "Makefile.am" => Some("Makefile"),
        "CMakeLists.txt" => Some("CMakeLists.txt"),
        "setup.py" => Some("setup.py"),
        "pyproject.toml" => Some("pyproject.toml"),
        "go.mod" => Some("go.mod"),
        "build.sh" => Some("build.sh"),
        _ => None,
    }
}

/// Prefer the strongest build-system signal when a source tree ships several
/// build-system files at once.
pub(super) fn marker_rank(marker: &str) -> u8 {
    match marker {
        "configure" | "configure.ac" => 6,
        "Cargo.toml" => 5,
        "meson.build" => 4,
        "CMakeLists.txt" => 4,
        "setup.py" | "pyproject.toml" => 3,
        "go.mod" => 5,
        "build.sh" => 1,
        "Makefile" => 2,
        _ => 0,
    }
}

/// Refuses text that cannot sit on a single recipe line.
pub(super) fn one_line(label: &str, value: &str) -> Result<()> {
    if value.chars().any(|c| c.is_control()) {
        bail!("{label} carries a control character, so it cannot go into a recipe");
    }
    Ok(())
}

pub(super) fn leaf(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default()
}

pub(super) fn suffix_of(file_name: &str) -> Option<&'static str> {
    ARCHIVE_SUFFIXES
        .iter()
        .find(|suffix| file_name.ends_with(**suffix))
        .copied()
}

/// Strips the platform tail of a downloaded program name, for example
/// `-linux-amd64`, `-linux-arm64`, or `-x86_64-unknown-linux-gnu`.
pub(super) fn strip_platform_suffix(stem: &str) -> &str {
    let mut rest = stem;
    for suffix in ["-gnu", "-musl"] {
        if let Some(head) = rest.strip_suffix(suffix) {
            rest = head;
        }
    }
    let head = match rest.rfind("-linux-") {
        Some(at) => &rest[..at],
        None => match rest.strip_suffix("-linux") {
            Some(head) => head,
            None => rest,
        },
    };
    head.strip_suffix("-unknown").unwrap_or(head)
}

/// Reads a package name, and a version when the file name carries one, from a
/// bare program name.
pub(crate) fn raw_binary_identity(file_name: &str) -> Option<(String, Option<String>)> {
    let stem = strip_platform_suffix(file_name.trim_end_matches(".exe"));
    if stem.is_empty() {
        return None;
    }
    if let Some((name, version)) = split_name(stem) {
        return Some((name, Some(version)));
    }
    let mut parts: Vec<&str> = stem.split('-').filter(|part| !part.is_empty()).collect();
    if parts.len() > 1 && crate::ARCH_SEGMENTS.contains(parts.last()?) {
        parts.pop();
    }
    if parts.is_empty() {
        return None;
    }
    let name = parts.join("-");
    plain(&name).then_some((name, None))
}

/// `thing-1.2.0-x86_64` becomes `("thing", "1.2.0")`; a trailing release
/// number stays with the version.
pub(crate) fn split_name(stem: &str) -> Option<(String, String)> {
    let mut parts: Vec<&str> = stem.split('-').filter(|part| !part.is_empty()).collect();
    if parts.len() > 1 && crate::ARCH_SEGMENTS.contains(parts.last()?) {
        parts.pop();
    }
    // The version starts at the first component that begins with a digit; a
    // trailing release number stays with it: thing-1.2.0-1-x86_64. When the
    // first component itself begins with a digit, the next numeric component
    // begins the version.
    let mut version_at = parts
        .iter()
        .position(|part| part.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    if version_at == 0 {
        if parts.len() > 1 && parts[1].chars().next().is_some_and(|c| c.is_ascii_digit()) {
            version_at = 1;
        } else {
            return None;
        }
    }
    let name = parts[..version_at].join("-");
    let version = parts[version_at..].join("-");
    if !plain(&name) || !plain(&version) {
        return None;
    }
    Some((name, version))
}

/// A source archive downloaded from a branch often has no version component:
/// `thing-main.tar.gz` or `thing.tar.gz`. Keep the repository name and use the
/// documented `0` placeholder until a recipe or release supplies the version.
pub(crate) fn source_name(stem: &str) -> Option<String> {
    let name = ["-main", "-master", "-develop", "-trunk", "-HEAD"]
        .iter()
        .find_map(|suffix| stem.strip_suffix(suffix))
        .unwrap_or(stem);
    plain(name).then(|| name.to_string())
}

/// dpkg names a package `name_version_arch`, with the architecture optional.
pub(crate) fn split_deb_name(stem: &str) -> Option<(String, String)> {
    let mut parts = stem.split('_').filter(|part| !part.is_empty());
    let name = parts.next()?;
    let version = parts.next()?;
    if !plain(name) || !plain(version) {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// dpkg versions may carry an epoch (`1:1.0.0.87`); the store path should not
/// contain a colon, and the epoch rarely distinguishes two builds.
pub(super) fn strip_epoch(version: &str) -> String {
    match version.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) => {
            rest.to_string()
        }
        _ => version.to_string(),
    }
}

pub(super) fn version_ok(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '-' | ':'))
}

pub(super) fn plain(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '-'))
}
