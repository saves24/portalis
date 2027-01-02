use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::Result;

use super::links::{owned_config_link, run};
use super::rules::{sysusers_config_rules, tmpfiles_config_dir_rules};
use super::ConfigKind;
use crate::paths::Paths;
use crate::profile::model::{profile_name, read_current_manifest};
use crate::store::layout::list_entries;

/// Collects the tmpfiles/sysusers config targets declared by the active
/// members of the current profile manifest.
fn active_member_runtime_targets(paths: &Paths) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
    let Some(manifest) = read_current_manifest(paths, &profile_name(paths))? else {
        return Ok((BTreeSet::new(), BTreeSet::new()));
    };
    let entries = list_entries(paths)?;
    let mut sysusers = BTreeSet::new();
    let mut tmpfiles = BTreeSet::new();
    for member in &manifest.members {
        if !member.active {
            continue;
        }
        let Some(entry) = entries
            .iter()
            .find(|entry| entry.id == member.store_id.as_str())
        else {
            continue;
        };
        let Some(capability) = &entry.manifest.runtime_capability else {
            continue;
        };
        sysusers.extend(capability.sysusers.iter().cloned());
        tmpfiles.extend(capability.tmpfiles.iter().cloned());
    }
    Ok((sysusers, tmpfiles))
}

/// Collects the /var directories managed by the current profile's active
/// tmpfiles configs (host-owned symlinks into the current generation).
pub(crate) fn tmpfiles_managed_var_dirs(paths: &Paths) -> Result<BTreeSet<String>> {
    let (_sysusers, tmpfiles) = active_member_runtime_targets(paths)?;

    let mut dirs = BTreeSet::new();
    for target in &tmpfiles {
        let Some(host) = owned_config_link(paths, target, ConfigKind::Tmpfiles) else {
            continue;
        };
        let text = match std::fs::read_to_string(&host) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} is not valid UTF-8 ({error}); skipping",
                    host.display()
                ));
                continue;
            }
        };
        let parsed = match tmpfiles_config_dir_rules(&text) {
            Ok(parsed) => parsed,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} rejected: {error}; skipping",
                    host.display()
                ));
                continue;
            }
        };
        dirs.extend(parsed);
    }
    Ok(dirs)
}

pub(crate) fn apply(paths: &Paths) -> Result<bool> {
    if !paths.allows_host_integration() || paths.root != Path::new("/") {
        return Ok(false);
    }
    let (sysusers, tmpfiles) = active_member_runtime_targets(paths)?;
    if sysusers.is_empty() && tmpfiles.is_empty() {
        return Ok(false);
    }

    let mut sysusers_hosts: Vec<PathBuf> = Vec::new();
    for target in &sysusers {
        let Some(host) = owned_config_link(paths, target, ConfigKind::Sysusers) else {
            continue;
        };
        if !host.exists() {
            crate::util::warn(format_args!(
                "sysusers config {} is missing on the host; skipping",
                host.display()
            ));
            continue;
        }
        let text = match std::fs::read_to_string(&host) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "sysusers config {} is not valid UTF-8 ({error}); skipping",
                    host.display()
                ));
                continue;
            }
        };
        if let Err(error) = sysusers_config_rules(&text) {
            crate::util::warn(format_args!(
                "sysusers config {} rejected: {error}; skipping",
                host.display()
            ));
            continue;
        }
        sysusers_hosts.push(host);
    }

    let mut required_tmpfiles_dirs: BTreeSet<String> = BTreeSet::new();
    let mut tmpfiles_hosts: Vec<PathBuf> = Vec::new();
    for target in &tmpfiles {
        let Some(host) = owned_config_link(paths, target, ConfigKind::Tmpfiles) else {
            continue;
        };
        if !host.exists() {
            crate::util::warn(format_args!(
                "tmpfiles config {} is missing on the host; skipping",
                host.display()
            ));
            continue;
        }
        let text = match std::fs::read_to_string(&host) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} is not valid UTF-8 ({error}); skipping",
                    host.display()
                ));
                continue;
            }
        };
        let dirs = match tmpfiles_config_dir_rules(&text) {
            Ok(dirs) => dirs,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} rejected: {error}; skipping",
                    host.display()
                ));
                continue;
            }
        };
        required_tmpfiles_dirs.extend(dirs);
        tmpfiles_hosts.push(host);
    }

    let mut ran = false;
    if !sysusers_hosts.is_empty() {
        match crate::util::trusted_program("systemd-sysusers") {
            Some(tool) => {
                let mut command = std::process::Command::new(tool);
                for host in &sysusers_hosts {
                    command.arg(host);
                }
                ran = true;
                if let Some(status) = run(&mut command) {
                    if !status.success() {
                        crate::util::warn(format_args!("systemd-sysusers exited with {status}"));
                    }
                }
            }
            None => {
                crate::util::warn(format_args!(
                    "systemd-sysusers not found; skipping user registration"
                ));
            }
        }
    }

    if !tmpfiles_hosts.is_empty() {
        match crate::util::trusted_program("systemd-tmpfiles") {
            Some(tool) => {
                let mut command = std::process::Command::new(tool);
                command.arg("--create");
                for host in &tmpfiles_hosts {
                    command.arg(host);
                }
                ran = true;
                if let Some(status) = run(&mut command) {
                    if !status.success() {
                        crate::util::warn(format_args!("systemd-tmpfiles exited with {status}"));
                    }
                }
            }
            None => {
                crate::util::warn(format_args!(
                    "systemd-tmpfiles not found; skipping tmpfiles creation"
                ));
            }
        }
    }

    for dir in &required_tmpfiles_dirs {
        let host = paths.under_path(Path::new(dir));
        match std::fs::symlink_metadata(&host) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            Ok(_) => {
                crate::util::warn(format_args!(
                    "{dir}: tmpfiles rule did not create required /var directory"
                ));
            }
            Err(error) => {
                crate::util::warn(format_args!(
                    "{dir}: tmpfiles rule did not create required /var directory ({error})"
                ));
            }
        }
    }

    Ok(ran)
}
