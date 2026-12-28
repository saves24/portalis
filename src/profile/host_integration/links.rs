use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::Result;

use crate::paths::Paths;
use crate::profile::model::{current_path, profile_name};
use crate::util::host_fs::{self, HostFileSpec};

use super::{ConfigKind, EtcCandidate};

// Host config must be a symlink to the current generation's sw config file.
pub(crate) fn owned_config_link(paths: &Paths, target: &str, kind: ConfigKind) -> Option<PathBuf> {
    let prefix = Path::new(kind.prefix());
    let Ok(relative) = Path::new(target).strip_prefix(prefix) else {
        crate::util::warn(format_args!(
            "config {} is not under {}; skipping",
            target,
            kind.prefix()
        ));
        return None;
    };
    let components: Vec<Component<'_>> = relative.components().collect();
    if components.is_empty()
        || components
            .iter()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        crate::util::warn(format_args!(
            "config {} has an unusable relative path; skipping",
            target
        ));
        return None;
    }
    if target.chars().any(char::is_control) {
        crate::util::warn(format_args!(
            "config {} contains control characters; skipping",
            target
        ));
        return None;
    }

    let current = match std::fs::canonicalize(current_path(paths, &profile_name(paths))) {
        Ok(current) => current,
        Err(error) => {
            crate::util::warn(format_args!(
                "cannot resolve the current profile generation for {target}: {error}; skipping"
            ));
            return None;
        }
    };
    let expected = current.join("sw").join(kind.tree_dir()).join(relative);

    let host = paths.under_path(Path::new(target));
    let meta = match std::fs::symlink_metadata(&host) {
        Ok(meta) => meta,
        Err(error) => {
            crate::util::warn(format_args!(
                "config {} is unreadable ({error}); skipping",
                host.display()
            ));
            return None;
        }
    };
    if !meta.file_type().is_symlink() {
        crate::util::warn(format_args!(
            "config {} is not a symlink; skipping",
            host.display()
        ));
        return None;
    }
    let link = match std::fs::read_link(&host) {
        Ok(link) => link,
        Err(error) => {
            crate::util::warn(format_args!(
                "cannot read the symlink {}: {error}; skipping",
                host.display()
            ));
            return None;
        }
    };
    if link != expected {
        crate::util::warn(format_args!(
            "config {} points at {} instead of {}; skipping",
            host.display(),
            link.display(),
            expected.display()
        ));
        return None;
    }
    let expected_meta = match std::fs::metadata(&expected) {
        Ok(meta) => meta,
        Err(error) => {
            crate::util::warn(format_args!(
                "the profile-owned target {} is unreadable ({error}); skipping",
                expected.display()
            ));
            return None;
        }
    };
    if !expected_meta.is_file() {
        crate::util::warn(format_args!(
            "the profile-owned target {} is not a regular file; skipping",
            expected.display()
        ));
        return None;
    }
    Some(host)
}

pub(super) fn run(command: &mut std::process::Command) -> Option<std::process::ExitStatus> {
    match command.status() {
        Ok(status) => Some(status),
        Err(error) => {
            crate::util::warn(format_args!(
                "failed to run {}: {error}",
                command.get_program().display()
            ));
            None
        }
    }
}

pub(super) fn host_spec(candidate: &EtcCandidate) -> HostFileSpec {
    HostFileSpec {
        mode: candidate.mode,
        uid: candidate.uid,
        gid: candidate.gid,
    }
}

/// Creates a new host file via host_fs.
pub(super) fn create_host_file(candidate: &EtcCandidate, host: &Path, bytes: &[u8]) -> Result<()> {
    host_fs::create_file(&host_spec(candidate), host, bytes)
}

/// Replaces a host file via host_fs.
pub(super) fn replace_host_file(
    candidate: &EtcCandidate,
    host: &Path,
    expected_bytes: &[u8],
    expected_meta: &fs::Metadata,
    new_bytes: &[u8],
) -> Result<()> {
    host_fs::replace_file(
        &host_spec(candidate),
        host,
        expected_bytes,
        expected_meta,
        new_bytes,
    )
}

/// Creates a new host symlink via host_fs.
pub(super) fn create_host_symlink(
    candidate: &EtcCandidate,
    host: &Path,
    target: &str,
) -> Result<()> {
    host_fs::create_symlink(&host_spec(candidate), host, target)
}

/// Replaces a host symlink via host_fs.
pub(super) fn replace_host_symlink(
    candidate: &EtcCandidate,
    host: &Path,
    old_target: &str,
    new_target: &str,
) -> Result<()> {
    host_fs::replace_symlink(&host_spec(candidate), host, old_target, new_target)
}
