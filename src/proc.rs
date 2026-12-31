//! Process inspection: who is using a store or a live path.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

/// True when `path` is `root` or lies below it; `/usr/bin` is below `/usr` and
/// `/usrx` is not.
fn under(path: &str, root: &str) -> bool {
    if root == "/" {
        return path.starts_with('/');
    }
    if path == root {
        return true;
    }
    match path.strip_prefix(root) {
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

/// `/proc/<pid>/maps` escapes spaces and newlines with octal codes.
fn unescape(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let digits = &bytes[index + 1..index + 4];
            if digits.iter().all(|byte| (b'0'..=b'7').contains(byte)) {
                let value = (digits[0] - b'0') as u16 * 64
                    + (digits[1] - b'0') as u16 * 8
                    + (digits[2] - b'0') as u16;
                if value <= u8::MAX as u16 {
                    out.push(value as u8);
                    index += 4;
                    continue;
                }
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A mapped or opened file keeps this suffix once it was replaced; the path that
/// matters is the one before it.
fn clean(candidate: &str) -> String {
    unescape(candidate.trim_end_matches(" (deleted)"))
}

/// The file name a maps line points at, if it has one.
fn maps_path(line: &str) -> Option<&str> {
    let mut parts = line.splitn(6, ' ');
    parts.next()?; // address range
    parts.next()?; // permissions
    parts.next()?; // offset
    parts.next()?; // device
    parts.next()?; // inode
    let path = parts.next()?.trim();
    path.starts_with('/').then_some(path)
}

pub(crate) fn processes_using_scoped(store: &Path, user_scope: bool) -> Result<Vec<(u32, String)>> {
    processes_using_many_in(Path::new("/proc"), &[store], user_scope)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no store"))
}


/// Collect the paths one process may hold (exe, cwd, maps, fd); the second
/// value says a source could not be read.
fn process_paths(proc_dir: &Path) -> (Vec<String>, bool) {
    let mut paths = Vec::new();
    let mut unreadable = false;
    match fs::read_link(proc_dir.join("exe")) {
        Ok(path) => paths.push(clean(&path.to_string_lossy())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => unreadable = true,
    }
    if !unreadable {
        match fs::read_link(proc_dir.join("cwd")) {
            Ok(path) => paths.push(clean(&path.to_string_lossy())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unreadable = true,
        }
    }
    if !unreadable {
        match fs::read_to_string(proc_dir.join("maps")) {
            Ok(maps) => paths.extend(maps.lines().filter_map(maps_path).map(clean)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unreadable = true,
        }
    }
    if !unreadable {
        match fs::read_dir(proc_dir.join("fd")) {
            Ok(descriptors) => {
                for descriptor in descriptors {
                    let descriptor = match descriptor {
                        Ok(entry) => entry,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => {
                            unreadable = true;
                            break;
                        }
                    };
                    match fs::read_link(descriptor.path()) {
                        Ok(path) => paths.push(clean(&path.to_string_lossy())),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) if error.raw_os_error() == Some(libc::EBADF) => {}
                        Err(_) => {
                            unreadable = true;
                            break;
                        }
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unreadable = true,
        }
    }
    (paths, unreadable)
}

/// Scan a proc filesystem for pids using any of `stores`; uninspectable pids are
/// reported as in use. Results align with `stores`.
fn processes_using_many_in(
    proc_root: &Path,
    stores: &[&Path],
    user_scope: bool,
) -> Result<Vec<Vec<(u32, String)>>> {
    if stores.is_empty() {
        return Ok(Vec::new());
    }
    let needles: Vec<String> = stores
        .iter()
        .map(|store| {
            let store = store
                .canonicalize()
                .unwrap_or_else(|_| (*store).to_path_buf());
            clean(&store.to_string_lossy())
        })
        .collect();
    let mut found: Vec<Vec<(u32, String)>> = stores.iter().map(|_| Vec::new()).collect();
    let mut blind: Vec<u32> = Vec::new();
    for entry in
        fs::read_dir(proc_root).with_context(|| format!("reading {}", proc_root.display()))?
    {
        let entry =
            entry.with_context(|| format!("reading an entry of {}", proc_root.display()))?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let (paths, unreadable) = process_paths(&proc_dir);
        let mut hit = false;
        for (needle, users) in needles.iter().zip(found.iter_mut()) {
            if paths.iter().any(|path| under(path, needle)) {
                hit = true;
                let command = fs::read_to_string(proc_dir.join("comm"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                users.push((pid, command));
            }
        }
        if unreadable && !hit {
            if user_scope {
                continue;
            }
            blind.push(pid);
        }
    }
    if !blind.is_empty() {
        blind.sort_unstable();
        let shown: Vec<String> = blind.iter().take(5).map(|pid| pid.to_string()).collect();
        bail!(
            "cannot tell whether {} is in use: no access to {} process(es) ({}{})",
            stores[0].display(),
            blind.len(),
            shown.join(", "),
            if blind.len() > shown.len() {
                ", …"
            } else {
                ""
            }
        );
    }
    for users in &mut found {
        users.sort();
        users.dedup();
    }
    Ok(found)
}

/// One `/proc` sweep for many stores; results align with `stores`.
pub(crate) fn processes_using_many_scoped(
    stores: &[&Path],
    user_scope: bool,
) -> Result<Vec<Vec<(u32, String)>>> {
    processes_using_many_in(Path::new("/proc"), stores, user_scope)
}



