use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{bail, Result};

use crate::lsm;
use crate::paths::Paths;

/// Returns the module name for a policy module path, stripping known .pp/.cil
/// compression suffixes.
pub(super) fn selinux_module_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    for suffix in [
        ".pp.bz2", ".pp.xz", ".pp.gz", ".pp.zst", ".pp", ".cil.bz2", ".cil.xz", ".cil.gz",
        ".cil.zst", ".cil",
    ] {
        if let Some(stem) = name.strip_suffix(suffix) {
            if stem.is_empty() {
                return None;
            }
            return Some(stem.to_string());
        }
    }
    None
}

/// Removes an installed SELinux policy module with `semodule -X 200 -r`.
pub(super) fn remove_selinux_module(
    tool: &Path,
    policy_type: Option<&str>,
    name: &str,
) -> Result<()> {
    let mut command = std::process::Command::new(tool);
    if let Some(policy_type) = policy_type {
        command.arg("-s").arg(policy_type);
    }
    command.arg("-X").arg("200").arg("-r").arg(name);
    let output = command
        .output()
        .map_err(|error| anyhow::anyhow!("failed to run semodule: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "semodule -r {name} exited with {}; stderr: {}",
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Removes stale SELinux policy modules on the host; best-effort.
pub(crate) fn remove_selinux_modules(paths: &Paths, names: &BTreeSet<String>) -> Result<()> {
    if paths.is_user() || paths.root != Path::new("/") {
        return Ok(());
    }
    if names.is_empty() {
        return Ok(());
    }
    let selinux_state = lsm::current().selinux;
    if !matches!(
        selinux_state,
        lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
    ) {
        return Ok(());
    }
    let Some(tool) = crate::util::trusted_program("semodule") else {
        crate::util::warn(format_args!(
            "semodule not found; skipping SELinux policy module removal"
        ));
        return Ok(());
    };
    let policy_type = selinux_policy_type();
    for name in names {
        if let Err(error) = remove_selinux_module(&tool, policy_type.as_deref(), name) {
            crate::util::warn(format_args!(
                "failed to remove SELinux policy module {name}: {error}"
            ));
        }
    }
    Ok(())
}

/// Removes recorded SELinux policy modules.
pub(crate) fn remove_recorded_selinux_modules(paths: &Paths) -> Result<()> {
    if paths.is_user() || paths.root != Path::new("/") {
        return Ok(());
    }
    let selinux_state = lsm::current().selinux;
    if !matches!(
        selinux_state,
        lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
    ) {
        return Ok(());
    }
    let recorded = crate::profile::host_links::recorded_selinux_modules(paths)?;
    if recorded.is_empty() {
        return Ok(());
    }
    remove_selinux_modules(paths, &recorded)?;
    crate::profile::host_links::set_selinux_modules(paths, BTreeSet::new())?;
    Ok(())
}

/// Reads the SELINUXTYPE from /etc/selinux/config, if a valid one is present.
pub(super) fn selinux_policy_type() -> Option<String> {
    let text = std::fs::read_to_string("/etc/selinux/config").ok()?;
    for line in text.lines() {
        let Some(value) = line.trim().strip_prefix("SELINUXTYPE=") else {
            continue;
        };
        let value = value.trim().trim_end_matches('\r');
        if !value.is_empty()
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Some(value.to_string());
        }
    }
    None
}
