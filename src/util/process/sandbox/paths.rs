//! Readable paths and the Landlock ruleset built from them.
use anyhow::{bail, Result};
use std::io::Write;
use std::path::Path;

use super::super::BUILD_PATH;
use crate::util::sandbox::{read_only_view, sandbox_enabled, SandboxPolicy};

/// True when every directory from `/` to `path` is readable and executable by
/// another account, and the final file is executable.
fn world_accessible(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.ancestors().all(|part| {
        std::fs::metadata(part)
            .map(|meta| {
                let mode = meta.permissions().mode();
                if meta.is_dir() {
                    mode & 0o005 == 0o005
                } else {
                    mode & 0o001 != 0
                }
            })
            .unwrap_or(false)
    })
}

/// Paths a Landlock-confined step may read: the toolchain view, selected host
/// files, the workspace, dependency stores and recipe-declared inputs.
fn host_read_paths() -> Vec<std::path::PathBuf> {
    let mut paths: Vec<std::path::PathBuf> = read_only_view()
        .into_iter()
        .map(|(host, _)| std::path::PathBuf::from(host))
        .collect();
    for path in [
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
        "/dev/full",
        "/dev/tty",
        "/dev/fd",
        "/proc/self",
        "/proc/self/exe",
        "/proc/self/fd",
        "/proc/cpuinfo",
        "/proc/meminfo",
        "/proc/version",
    ] {
        // The device node exists even when the process has no controlling
        // terminal; O_PATH can still fail there, so omit an unopenable tty.
        if path == "/dev/tty" && std::fs::OpenOptions::new().read(true).open(path).is_err() {
            continue;
        }
        if std::path::Path::new(path).exists() {
            paths.push(std::path::PathBuf::from(path));
        }
    }
    paths
}

fn toolchain_paths(program: &str) -> Vec<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if program.contains('/') {
        candidates.push(std::path::PathBuf::from(program));
    } else {
        let search: Vec<_> = std::env::split_paths(&BUILD_PATH).collect();
        for directory in search {
            let candidate = directory.join(program);
            if candidate.exists() {
                candidates.push(candidate);
                break;
            }
        }
        if candidates.is_empty() {
            for directory in [
                "/usr/local/sbin",
                "/usr/local/bin",
                "/usr/sbin",
                "/usr/bin",
                "/sbin",
                "/bin",
            ] {
                let candidate = std::path::Path::new(directory).join(program);
                if candidate.exists() {
                    candidates.push(candidate);
                    break;
                }
            }
        }
    }
    let mut paths = Vec::new();
    for candidate in candidates {
        let Ok(canonical) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !world_accessible(&canonical) {
            continue;
        }
        let Some(parent) = canonical.parent() else {
            continue;
        };
        paths.push(parent.to_path_buf());
        if let Some(root) = parent.parent() {
            paths.push(root.to_path_buf());
        }
    }
    paths
}

fn policy_paths(policy: Option<&SandboxPolicy>) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    if let Some(policy) = policy {
        for path in &policy.read {
            if std::path::Path::new(path).exists() {
                paths.push(std::path::PathBuf::from(path));
            }
        }
        for (_, store) in &policy.deps {
            if store.exists() {
                paths.push(store.clone());
            }
        }
    }
    paths
}

fn readable_paths(
    policy: Option<&SandboxPolicy>,
    cwd: &Path,
    program: &str,
) -> Vec<std::path::PathBuf> {
    let mut paths = host_read_paths();
    paths.push(cwd.to_path_buf());
    // The build workspace and its source tree.
    for ancestor in cwd.ancestors() {
        if ancestor
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| name.starts_with("build-"))
            .unwrap_or(false)
        {
            paths.push(ancestor.to_path_buf());
            break;
        }
    }
    paths.extend(toolchain_paths(program));
    paths.extend(policy_paths(policy));
    paths
}

/// Builds the Landlock ruleset for this step, if that is the active mechanism.
pub(crate) fn landlock_ruleset(
    sandbox_required: bool,
    policy: Option<&SandboxPolicy>,
    confine_writes: Option<&[&Path]>,
    program: &str,
    cwd: &Path,
    log: &mut std::fs::File,
) -> Result<Option<crate::landlock::Ruleset>> {
    if sandbox_required && !sandbox_enabled() {
        if !crate::landlock::available() {
            bail!("neither bubblewrap nor landlock is available for build steps");
        }
        let writable: Vec<std::path::PathBuf> = match policy {
            Some(policy) if !policy.writable.is_empty() => policy
                .writable
                .iter()
                .map(std::path::PathBuf::from)
                .collect(),
            _ => vec![cwd.to_path_buf()],
        };
        let readable = readable_paths(policy, cwd, program);
        let allow_network = policy.map(|p| p.network).unwrap_or(false);
        if !allow_network && crate::landlock::abi_version().unwrap_or(0) < 4 {
            bail!(
                "refusing an offline build: this kernel's Landlock ABI is older than 4 and cannot restrict network sockets"
            );
        }
        return Ok(Some(crate::landlock::Ruleset::for_build(
            &writable,
            &readable,
            allow_network,
        )?));
    }
    if let Some(roots) = confine_writes {
        if crate::landlock::available() {
            let owned: Vec<std::path::PathBuf> =
                roots.iter().map(|path| path.to_path_buf()).collect();
            let readable = readable_paths(policy, cwd, program);
            return Ok(Some(crate::landlock::Ruleset::for_build(
                &owned, &readable, false,
            )?));
        }
        writeln!(
            log,
            "sandbox  none: landlock is unavailable, writes are not confined"
        )?;
    }
    Ok(None)
}
