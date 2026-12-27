//! Host paths the manager keeps out of manifests and links.

use super::walk::normalize;
use anyhow::{bail, Result};

const SENSITIVE_TARGETS: &[&str] = &[
    "/boot",
    "/dev",
    "/etc/fstab",
    "/etc/gshadow",
    "/etc/group",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/machine-id",
    "/etc/nsswitch.conf",
    "/etc/os-release",
    "/etc/resolv.conf",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/passwd-",
    "/etc/group-",
    "/etc/shadow-",
    "/etc/gshadow-",
    "/etc/sudoers.d",
    "/etc/ld.so.preload",
    "/etc/ssh/sshd_config",
    "/etc/ssh/ssh_host_rsa_key",
    "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
    "/etc/ssl/private",
    "/etc/sysctl.conf",
    "/etc/timezone",
    "/home",
    "/proc",
    "/root",
    "/run",
    "/sys",
];

const MANAGER_TARGETS: &[&str] = &[
    "/etc/portalis",
    "/var/lib/portalis",
    "/var/db/portalis",
    "/var/log/portalis",
    crate::paths::VAR_ROOT,
    "/usr/lib/portalis",
    "/usr/bin/moirse",
    "/usr/bin/portalis",
];

pub(super) fn is_forbidden_package_path(path: &str) -> bool {
    let normalized = normalize(path);
    MANAGER_TARGETS
        .iter()
        .chain(SENSITIVE_TARGETS.iter())
        .any(|target| {
            let target = target.trim_start_matches('/');
            normalized == target || normalized.starts_with(&format!("{target}/"))
        })
}

/// Rejects manifest paths that land on host-sensitive or manager locations.
pub(super) fn validate_sensitive_path(path: &str, _package: Option<&str>) -> Result<()> {
    if is_forbidden_package_path(path) {
        bail!("manifest path is reserved for the host or manager: {path}");
    }
    Ok(())
}
