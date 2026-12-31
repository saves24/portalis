use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use super::links::{owned_config_link, run};
use super::rules::{sysusers_config_rules, tmpfiles_config_dir_rules};
use super::selinux::{remove_selinux_module, selinux_module_name, selinux_policy_type};
use super::ConfigKind;
use crate::lsm;
use crate::paths::Paths;
use crate::profile::model::{profile_name, read_current_manifest};
use crate::store::layout::list_entries;

pub(crate) fn apply(
    paths: &Paths,
    links: &crate::profile::host_links::HostLinkSnapshot,
) -> Result<bool> {
    if !paths.allows_host_integration() || paths.root != Path::new("/") {
        return Ok(false);
    }
    let Some(manifest) = read_current_manifest(paths, &profile_name(paths))? else {
        return Ok(false);
    };
    let previous_selinux_modules: BTreeSet<String> =
        crate::profile::host_links::recorded_selinux_modules(paths)?;

    let entries = list_entries(paths)?;
    let mut sysusers = BTreeSet::new();
    let mut tmpfiles = BTreeSet::new();
    let mut selinux = BTreeSet::new();
    for member in &manifest.members {
        if !member.active {
            continue;
        }
        let Some(entry) = entries.iter().find(|entry| entry.id == member.store_id.as_str()) else {
            continue;
        };
        let Some(capability) = &entry.manifest.runtime_capability else {
            continue;
        };
        sysusers.extend(capability.sysusers.iter().cloned());
        tmpfiles.extend(capability.tmpfiles.iter().cloned());
        selinux.extend(capability.selinux_policy.iter().cloned());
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

    let mut selinux_hosts: Vec<PathBuf> = Vec::new();
    let mut desired_selinux_modules: BTreeSet<String> = BTreeSet::new();
    for target in &selinux {
        if !crate::store::detect::is_selinux_policy_module(target) {
            crate::util::warn(format_args!(
                "SELinux policy module {} is not a valid policy module path; skipping",
                target
            ));
            continue;
        }
        let Some(host) = owned_config_link(paths, target, ConfigKind::Selinux) else {
            continue;
        };
        if !host.exists() {
            crate::util::warn(format_args!(
                "SELinux policy module {} is missing on the host; skipping",
                host.display()
            ));
            continue;
        }
        match selinux_module_name(&host) {
            Some(name) => {
                desired_selinux_modules.insert(name);
                selinux_hosts.push(host);
            }
            None => {
                crate::util::warn(format_args!(
                    "SELinux policy module {} has no usable module name; skipping",
                    host.display()
                ));
            }
        }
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

    if !desired_selinux_modules.is_empty() || !previous_selinux_modules.is_empty() {
        let security = lsm::current();
        let selinux_state = security.selinux;
        let active = matches!(
            selinux_state,
            lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
        );
        if active {
            let tool = match crate::util::trusted_program("semodule") {
                Some(tool) => tool,
                None => bail!("semodule not found; cannot install SELinux policy modules"),
            };
            let policy_type = selinux_policy_type();
            if !desired_selinux_modules.is_empty() {
                let mut command = std::process::Command::new(&tool);
                if let Some(policy_type) = policy_type.as_deref() {
                    command.arg("-s").arg(policy_type);
                }
                command.arg("-X").arg("200").arg("-i");
                for host in &selinux_hosts {
                    command.arg(host);
                }
                ran = true;
                let status = command
                    .status()
                    .map_err(|error| anyhow::anyhow!("failed to run semodule: {error}"))?;
                if !status.success() {
                    bail!(
                        "semodule exited with {status}; SELinux policy modules were not installed"
                    );
                }
            }
            let mut remaining_stale: BTreeSet<String> = BTreeSet::new();
            for name in previous_selinux_modules.difference(&desired_selinux_modules) {
                match remove_selinux_module(&tool, policy_type.as_deref(), name) {
                    Ok(()) => {
                        ran = true;
                    }
                    Err(error) => {
                        crate::util::warn(format_args!(
                            "failed to remove stale SELinux policy module {name}: {error}"
                        ));
                        remaining_stale.insert(name.clone());
                    }
                }
            }
            let recorded: BTreeSet<String> = desired_selinux_modules
                .union(&remaining_stale)
                .cloned()
                .collect();
            if recorded != previous_selinux_modules {
                crate::profile::host_links::set_selinux_modules(paths, recorded)?;
            }
        } else if selinux_state != lsm::SelinuxState::Disabled {
            crate::util::warn(format_args!(
                "SELinux state is {}; skipping SELinux policy module installation",
                selinux_state.as_str()
            ));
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
                if ran {
                    bail!("{dir}: tmpfiles rule did not create required /var directory; sysusers/tmpfiles host side effects may already have taken effect and will not be rolled back");
                }
                bail!("{dir}: tmpfiles rule did not create required /var directory");
            }
            Err(error) => {
                if ran {
                    bail!("{dir}: tmpfiles rule did not create required /var directory ({error}); sysusers/tmpfiles host side effects may already have taken effect and will not be rolled back");
                }
                bail!("{dir}: tmpfiles rule did not create required /var directory ({error})");
            }
        }
    }

    crate::profile::host_links::sync_selinux_labels(paths, links)?;

    Ok(ran)
}
