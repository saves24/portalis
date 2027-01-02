//! Host paths the manager keeps out of manifests and links.

use super::walk::normalize;
use anyhow::{bail, Result};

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
    MANAGER_TARGETS.iter().any(|target| {
        let target = target.trim_start_matches('/');
        normalized == target || normalized.starts_with(&format!("{target}/"))
    })
}

/// Rejects manifest paths that land on manager-owned locations.
pub(super) fn validate_sensitive_path(path: &str, _package: Option<&str>) -> Result<()> {
    if is_forbidden_package_path(path) {
        bail!("manifest path is reserved for the manager: {path}");
    }
    Ok(())
}
