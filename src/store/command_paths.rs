//! Shared command-directory whitelist for Store plans and host integration.

use std::path::Path;

/// Directories whose executable files are exposed as Store commands.
pub(crate) const COMMAND_DIRECTORIES: [&str; 10] = [
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/libexec",
    "/usr/local/libexec",
    "/usr/games",
    "/opt",
    "/bin",
    "/sbin",
];

/// True when `path` is a strict descendant of a whitelisted command directory.
pub(crate) fn is_command_path(path: &str) -> bool {
    let path = Path::new(path);
    if !path.is_absolute() {
        return false;
    }
    COMMAND_DIRECTORIES.iter().any(|directory| {
        path.strip_prefix(directory)
            .is_ok_and(|rest| rest.components().next().is_some())
    })
}

/// True when the entry qualifies as a command: whitelisted path, executable,
/// or a symlink (Symlink mode is not meaningful on Linux; the link path decides).
pub(crate) fn is_command_entry(
    kind: &crate::store::plan::PlanEntryKind,
    mode: u32,
    target: &str,
) -> bool {
    if let Some(name) = std::path::Path::new(target)
        .file_name()
        .and_then(|name| name.to_str())
    {
        if name.contains(".so") {
            return false;
        }
    }
    matches!(
        kind,
        crate::store::plan::PlanEntryKind::File { .. }
            | crate::store::plan::PlanEntryKind::Symlink { .. }
    ) && is_command_path(target)
        && (mode & 0o111 != 0 || matches!(kind, crate::store::plan::PlanEntryKind::Symlink { .. }))
}

