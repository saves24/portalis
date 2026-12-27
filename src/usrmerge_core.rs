//! Shared usrmerge directory mappings between legacy top-level paths
//! (`/bin`) and their `/usr` canonical forms (`/usr/bin`).

/// Pairs of `(sw tree directory name, canonical /usr host directory)`.
pub(crate) const USRMERGE_DIRS: &[(&str, &str)] = &[
    ("bin", "/usr/bin"),
    ("sbin", "/usr/sbin"),
    ("lib", "/usr/lib"),
    ("lib64", "/usr/lib64"),
];

/// Maps a legacy top-level path (e.g. `/bin/tool`) onto its canonical `/usr`
/// path (`/usr/bin/tool`). Returns `None` when the path is not under one of
/// the aliased legacy directories.
pub(crate) fn canonical_usrmerge_target(target: &str) -> Option<String> {
    for (name, canonical) in USRMERGE_DIRS {
        if let Some(rest) = target.strip_prefix(&format!("/{name}/")) {
            return Some(format!("{canonical}/{rest}"));
        }
    }
    None
}
