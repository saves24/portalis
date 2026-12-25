//! Read-only runtime integrity inspection for portalisd.
//!
//! The CLI has its own runtime selection code; this module only reports what
//! the daemon can see without executing an untrusted candidate.

use sha2::Digest;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::paths::Paths;
use crate::portalisd::protocol::RuntimeStatus;

pub fn inspect(paths: &Paths) -> RuntimeStatus {
    if paths.is_user() {
        return inspect_user(paths);
    }
    let pstratum = paths.pstratum();
    match std::fs::symlink_metadata(&pstratum) {
        Ok(metadata) => {
            if let Some(problem) = validate(&pstratum, &metadata) {
                return RuntimeStatus {
                    backend: "pstratum".into(),
                    path: pstratum.to_string_lossy().to_string(),
                    version: version(paths),
                    ok: false,
                    problem: Some(problem),
                };
            }
            let version = version(paths);
            if let Some(problem) = integrity(paths, &pstratum) {
                return RuntimeStatus {
                    backend: "pstratum".into(),
                    path: pstratum.to_string_lossy().to_string(),
                    version,
                    ok: false,
                    problem: Some(problem),
                };
            }
            return RuntimeStatus {
                backend: "pstratum".into(),
                path: pstratum.to_string_lossy().to_string(),
                version,
                ok: true,
                problem: None,
            };
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return RuntimeStatus {
                backend: "pstratum".into(),
                path: pstratum.to_string_lossy().to_string(),
                version: None,
                ok: false,
                problem: Some(format!("cannot inspect pstratum: {error}")),
            };
        }
    }
    RuntimeStatus {
        backend: "none".into(),
        path: pstratum.to_string_lossy().to_string(),
        version: None,
        ok: false,
        problem: Some("pstratum is missing".into()),
    }
}

fn inspect_user(paths: &Paths) -> RuntimeStatus {
    let pstratum = paths.pstratum();
    match crate::runtime::backend::status_for(paths) {
        Ok(Some(selection)) => RuntimeStatus {
            backend: "pstratum".into(),
            path: selection.path.to_string_lossy().to_string(),
            version: selection.version,
            ok: true,
            problem: None,
        },
        Ok(None) => RuntimeStatus {
            backend: "none".into(),
            path: pstratum.to_string_lossy().to_string(),
            version: None,
            ok: false,
            problem: Some("pstratum is missing".into()),
        },
        Err(error) => RuntimeStatus {
            backend: "pstratum".into(),
            path: pstratum.to_string_lossy().to_string(),
            version: None,
            ok: false,
            problem: Some(format!("{error:#}")),
        },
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
    if metadata.mode() & 0o4000 == 0 {
        return Some(format!(
            "{} must be setuid root for privileged launchers",
            path.display()
        ));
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
    let text = std::fs::read_to_string(paths.pstratum_version()).ok()?;
    let version = text.lines().next()?.trim();
    (!version.is_empty()).then(|| version.to_string())
}

fn integrity(paths: &Paths, pstratum: &Path) -> Option<String> {
    let marker = match std::fs::read_to_string(paths.pstratum_version()) {
        Ok(marker) => marker,
        Err(_) => return Some("pstratum version marker is missing".into()),
    };
    let mut lines = marker.lines();
    let version = lines.next().unwrap_or_default().trim();
    let digest = lines.next().unwrap_or_default().trim();
    if version.is_empty() {
        return Some("pstratum version marker is missing".into());
    }
    if digest.len() != 64
        || !digest
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Some("pstratum version marker is invalid".into());
    }
    let bytes = match std::fs::read(pstratum) {
        Ok(bytes) => bytes,
        Err(_) => return Some("pstratum could not be read for integrity checking".into()),
    };
    let actual = format!("{:x}", sha2::Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(digest) {
        return Some("pstratum integrity check failed".into());
    }
    None
}
