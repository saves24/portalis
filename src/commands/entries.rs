//! Host entry points for commands installed in an alcove.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::db;

/// Prefixes whose executables get a host entry point.
const ENTRY_PREFIXES: [&str; 4] = ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"];
const MARKER: &str = "# moirse launcher";

fn is_entry_path(path: &str) -> bool {
    ENTRY_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix) && path.len() > prefix.len())
}

fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

/// True when the path exists inside the alcove and carries an execute bit.
fn executable_in_alcove(root: &Path, path: &str) -> bool {
    let inner = root.join(path.trim_start_matches('/'));
    fs::metadata(&inner)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn host_bin_dir() -> std::path::PathBuf {
    let host = crate::paths::Paths::new();
    if host.root == Path::new("/") {
        std::path::PathBuf::from("/usr/local/bin")
    } else {
        host.root.join("usr/local/bin")
    }
}

fn write_launcher(
    alcove: &str,
    pkg: &str,
    root: &Path,
    name: &str,
    target: &str,
    policy: &crate::alcove::policy::Policy,
) -> Result<Option<String>> {
    let entry = host_bin_dir().join(name);
    if entry.exists() {
        let existing = fs::read_to_string(&entry).unwrap_or_default();
        if !existing.contains(MARKER) {
            eprintln!(
                "note: {name} already exists and was not written by moirse; entry left alone"
            );
            return Ok(None);
        }
        if let Some((existing_pkg, existing_alcove)) = header_parts(&existing) {
            if existing_pkg != pkg || existing_alcove != alcove {
                bail!(
                    "refusing to overwrite {name}: it belongs to {existing_pkg} in alcove {existing_alcove}"
                );
            }
        }
    }
    let text = crate::alcove::launcher::script(alcove, pkg, root, target, policy)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o755)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&entry)
        .with_context(|| format!("writing {}", entry.display()))?;
    file.write_all(text.as_bytes())
        .with_context(|| format!("writing {}", entry.display()))?;
    fs::set_permissions(&entry, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting the mode of {}", entry.display()))?;
    Ok(Some(format!(
        "entry    /usr/local/bin/{name} -> {target} (alcove {alcove})"
    )))
}

/// Reads the package and alcove names from a launcher header.
fn header_parts(header: &str) -> Option<(&str, &str)> {
    let rest = header.split(" for ").nth(1)?;
    let pkg = rest.split(" in alcove ").next()?;
    let alcove = rest.split(" in alcove ").nth(1)?.split(';').next()?;
    Some((pkg, alcove))
}

/// Removes every launcher that belongs to one alcove.
pub(crate) fn remove_alcove(alcove: &str) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    let Ok(entries) = fs::read_dir(host_bin_dir()) else {
        return Ok(removed);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Some(header) = text.lines().find(|line| line.contains(MARKER)) else {
            continue;
        };
        let Some((_, found)) = header_parts(header) else {
            continue;
        };
        if found != alcove {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            removed.push(format!("entry    removed {}", path.display()));
        }
    }
    Ok(removed)
}

/// Removes launchers whose package is no longer installed in this alcove.
fn remove_stale(alcove: &str, db: &db::Db) -> Result<Vec<String>> {
    let installed: std::collections::HashSet<String> =
        db.packages()?.into_iter().map(|pkg| pkg.name).collect();
    let Ok(entries) = fs::read_dir(host_bin_dir()) else {
        return Ok(Vec::new());
    };
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Some(header) = text.lines().find(|line| line.contains(MARKER)) else {
            continue;
        };
        let Some((pkg, found)) = header_parts(header) else {
            continue;
        };
        if found != alcove {
            continue;
        }
        if installed.contains(pkg) {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            removed.push(format!(
                "entry    removed {} (package {pkg} left the alcove)",
                path.display()
            ));
        }
    }
    Ok(removed)
}

/// Writes host entry points for every executable a package installs.
pub(crate) fn refresh(alcove: &str, db: &db::Db) -> Result<Vec<String>> {
    let bin_dir = host_bin_dir();
    fs::create_dir_all(&bin_dir).with_context(|| format!("creating {}", bin_dir.display()))?;
    let root = crate::alcove::path(alcove)?;
    let alcoves = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("alcove path has no parent"))?
        .to_path_buf();
    let mut written = Vec::new();
    for pkg in db.packages()? {
        let policy = crate::alcove::policy::load(&alcoves, alcove, &pkg.name)?;
        for (path, sha, _link, mode) in db.files_of(&pkg.name)? {
            if !is_entry_path(&path) {
                continue;
            }
            let Some(name) = Path::new(&path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
            else {
                continue;
            };
            if !is_safe_name(&name) {
                continue;
            }
            if sha.is_empty() {
                // A link row: the target decides whether it can run.
                if !executable_in_alcove(&root, &path) {
                    continue;
                }
            } else if mode & 0o111 == 0 || mode & 0o6000 != 0 {
                continue;
            }
            if let Some(line) = write_launcher(alcove, &pkg.name, &root, &name, &path, &policy)? {
                written.push(line);
            }
        }
    }
    written.extend(remove_stale(alcove, db)?);
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_paths_are_the_ones_a_host_shell_reaches() {
        assert!(is_entry_path("/usr/bin/curl"));
        assert!(is_entry_path("/bin/sh"));
        assert!(!is_entry_path("/opt/wechat/wechat"));
        assert!(!is_entry_path("/usr/bin/"));
    }

    #[test]
    fn a_launcher_header_names_its_package_and_alcove() {
        let header = "# moirse launcher for curl in alcove work; reinstall to refresh";
        assert_eq!(header_parts(header), Some(("curl", "work")));
        assert_eq!(header_parts("# moirse launcher"), None);
        assert_eq!(header_parts("# nothing here"), None);
    }

    #[test]
    fn unsafe_entry_names_are_skipped() {
        assert!(is_safe_name("curl"));
        assert!(is_safe_name("g++"));
        assert!(!is_safe_name(".hidden"));
        assert!(!is_safe_name("a b"));
        assert!(!is_safe_name("x/y"));
    }
}
