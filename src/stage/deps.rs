pub(crate) fn dep_include_dirs(dep: &std::path::Path) -> Vec<std::path::PathBuf> {
    dep_dirs_named(dep, &["include"])
}

/// pkg-config directories a dependency actually installed into.
pub(crate) fn dep_pkgconfig_dirs(dep: &std::path::Path) -> Vec<std::path::PathBuf> {
    dep_dirs_named(dep, &["pkgconfig"])
}

/// Prefix roots a dependency exposes for CMake: the parent of every include or
/// library directory.
pub(crate) fn dep_prefix_dirs(dep: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for dir in dep_include_dirs(dep).into_iter().chain(dep_lib_dirs(dep)) {
        if let Some(parent) = dir.parent() {
            out.push(parent.to_path_buf());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn dep_dirs_named(dep: &std::path::Path, names: &[&str]) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in walkdir::WalkDir::new(dep).follow_links(false) {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if names.iter().any(|candidate| name == *candidate) {
            out.push(entry.path().to_path_buf());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Library directories a dependency actually installed into.
pub(crate) fn dep_lib_dirs(dep: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in walkdir::WalkDir::new(dep).follow_links(false) {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if !matches!(name.as_ref(), "lib" | "lib32" | "lib64" | "libx32") {
            continue;
        }
        if has_library(entry.path()) {
            out.push(entry.path().to_path_buf());
        }
    }
    out.sort();
    out.dedup();
    if out.is_empty() {
        out.push(dep.join("usr/lib"));
    }
    out
}

fn has_library(dir: &std::path::Path) -> bool {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().contains(".so"))
        })
        .unwrap_or(false)
}
