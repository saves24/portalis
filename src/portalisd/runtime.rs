//! Read-only runtime integrity inspection for portalisd.
//!
//! The CLI has its own runtime selection code; this module only reports what
//! the daemon can see without executing an untrusted candidate.

use sha2::Digest;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::portalisd::protocol::RuntimeStatus;

pub fn inspect(paths: &Paths) -> RuntimeStatus {
    let pwrap = paths.pwrap();
    match std::fs::symlink_metadata(&pwrap) {
        Ok(metadata) => {
            if let Some(problem) = validate(&pwrap, &metadata) {
                return RuntimeStatus {
                    backend: "pwrap".into(),
                    path: pwrap.to_string_lossy().to_string(),
                    version: version(paths),
                    ok: false,
                    problem: Some(problem),
                };
            }
            let version = version(paths);
            if let Some(problem) = integrity(paths, &pwrap) {
                return RuntimeStatus {
                    backend: "pwrap".into(),
                    path: pwrap.to_string_lossy().to_string(),
                    version,
                    ok: false,
                    problem: Some(problem),
                };
            }
            return RuntimeStatus {
                backend: "pwrap".into(),
                path: pwrap.to_string_lossy().to_string(),
                version,
                ok: true,
                problem: None,
            };
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return RuntimeStatus {
                backend: "pwrap".into(),
                path: pwrap.to_string_lossy().to_string(),
                version: None,
                ok: false,
                problem: Some(format!("cannot inspect pwrap: {error}")),
            };
        }
    }
    if let Some(bwrap) = trusted_in_path("bwrap") {
        return RuntimeStatus {
            backend: "bwrap".into(),
            path: bwrap.to_string_lossy().to_string(),
            version: None,
            ok: true,
            problem: Some("pwrap is missing; using the system bubblewrap fallback".into()),
        };
    }
    RuntimeStatus {
        backend: "none".into(),
        path: pwrap.to_string_lossy().to_string(),
        version: None,
        ok: false,
        problem: Some("pwrap is missing and no bubblewrap fallback is available".into()),
    }
}

fn validate(path: &Path, metadata: &std::fs::Metadata) -> Option<String> {
    if metadata.file_type().is_symlink() {
        return Some(format!("{} must not be a symbolic link", path.display()));
    }
    if !metadata.is_file() {
        return Some(format!("{} is not a regular file", path.display()));
    }
    if metadata.uid() != 0 {
        return Some(format!("{} must be owned by root", path.display()));
    }
    if metadata.mode() & 0o022 != 0 {
        return Some(format!(
            "{} must not be writable by group or other",
            path.display()
        ));
    }
    if metadata.mode() & 0o111 == 0 {
        return Some(format!("{} is not executable", path.display()));
    }
    if metadata.mode() & 0o444 == 0 {
        return Some(format!(
            "{} is not readable by unprivileged launchers",
            path.display()
        ));
    }
    if metadata.len() == 0 {
        return Some(format!("{} is empty", path.display()));
    }
    None
}

fn version(paths: &Paths) -> Option<String> {
    let text = std::fs::read_to_string(paths.pwrap_version()).ok()?;
    let version = text.lines().next()?.trim();
    (!version.is_empty()).then(|| version.to_string())
}

fn integrity(paths: &Paths, pwrap: &Path) -> Option<String> {
    let marker = match std::fs::read_to_string(paths.pwrap_version()) {
        Ok(marker) => marker,
        Err(_) => return Some("pwrap version marker is missing".into()),
    };
    let mut lines = marker.lines();
    let version = lines.next().unwrap_or_default().trim();
    let digest = lines.next().unwrap_or_default().trim();
    if version.is_empty() {
        return Some("pwrap version marker is missing".into());
    }
    if digest.len() != 64 || !digest.chars().all(|character| character.is_ascii_hexdigit()) {
        return Some("pwrap version marker is invalid".into());
    }
    let bytes = match std::fs::read(pwrap) {
        Ok(bytes) => bytes,
        Err(_) => return Some("pwrap could not be read for integrity checking".into()),
    };
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(digest) {
        return Some("pwrap integrity check failed".into());
    }
    None
}

fn trusted_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        let Ok(metadata) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        if metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.mode() & 0o111 == 0
            || metadata.len() == 0
        {
            continue;
        }
        return Some(candidate);
    }
    None
}
