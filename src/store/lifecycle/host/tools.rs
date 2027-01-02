//! Host tool directory scanning and debconf availability checks.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// Scans a host tool directory for regular, executable files and maps each one
/// to its staged counterpart. Symlinks are accepted when they resolve to a
/// regular executable file inside the same (canonical) tool directory; the
/// canonical file name becomes the staged target. Names must be valid UTF-8,
/// non-empty, and free of control characters; results are sorted for stable
/// link ordering and duplicate targets are emitted once.
pub(super) fn scan_host_tools(dir: &str, tools: &str) -> Vec<(String, String)> {
    let mut links = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return links,
    };
    let dir_canonical = fs::canonicalize(dir).unwrap_or_else(|_| PathBuf::from(dir));
    let relative_dir = dir.trim_start_matches('/');
    let mut seen = std::collections::HashSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let symlink_meta = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.is_empty() || name.chars().any(char::is_control) {
            continue;
        }
        let target_name = if symlink_meta.file_type().is_symlink() {
            let canonical = match fs::canonicalize(&path) {
                Ok(canonical) => canonical,
                Err(_) => continue,
            };
            if canonical.parent() != Some(dir_canonical.as_path()) {
                continue;
            }
            let metadata = match fs::metadata(&canonical) {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };
            if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
                continue;
            }
            let Some(canonical_name) = canonical.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            canonical_name.to_string()
        } else {
            if !symlink_meta.is_file() || symlink_meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
            name.clone()
        };
        if !seen.insert(target_name.clone()) {
            continue;
        }
        links.push((
            format!("{relative_dir}/{name}"),
            format!("{tools}/{target_name}"),
        ));
    }
    links.sort();
    links
}

pub(super) const HOST_DEBCONF_CONF: &str = r#"Config: configdb
Templates: templatedb

Name: config
Driver: File
Mode: 644
Reject-Type: password
Filename: /run/portalis-debconf/config.dat

Name: passwords
Driver: File
Mode: 600
Backup: false
Required: false
Accept-Type: password
Filename: /run/portalis-debconf/passwords.dat

Name: configdb
Driver: Stack
Stack: config, passwords

Name: templatedb
Driver: File
Mode: 644
Filename: /run/portalis-debconf/templates.dat
"#;

/// Returns true when the host has a usable debconf installation we can reuse:
/// `/usr/share/debconf/confmodule`, `/usr/share/debconf/frontend`,
/// `/usr/bin/perl` and `/usr/share/perl5/Debconf/Db.pm` must all exist as
/// regular files.
pub(super) fn host_debconf_available() -> bool {
    [
        "/usr/share/debconf/confmodule",
        "/usr/share/debconf/frontend",
        "/usr/bin/perl",
        "/usr/share/perl5/Debconf/Db.pm",
    ]
    .iter()
    .all(|path| fs::metadata(path).map(|md| md.is_file()).unwrap_or(false))
}
