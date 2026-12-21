//! Detects store payload runtime and host integration capabilities.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

use super::command_paths::is_command_path;
use super::plan::{PlanEntryKind, PlanEntryOrigin, StorePlan};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RuntimeCapability {
    #[serde(default)]
    pub(crate) commands: Vec<String>,
    #[serde(default)]
    pub(crate) services: Vec<String>,
    #[serde(default)]
    pub(crate) sysusers: Vec<String>,
    #[serde(default)]
    pub(crate) tmpfiles: Vec<String>,
    #[serde(default)]
    pub(crate) udev: Vec<String>,
    #[serde(default)]
    pub(crate) dbus: Vec<String>,
    #[serde(default)]
    pub(crate) firmware: Vec<String>,
    #[serde(default)]
    pub(crate) kernel_modules: Vec<String>,
    #[serde(default)]
    pub(crate) requires_init: bool,
}

impl RuntimeCapability {
    pub(crate) fn host_integration_required(&self) -> bool {
        !self.services.is_empty()
            || !self.sysusers.is_empty()
            || !self.tmpfiles.is_empty()
            || !self.udev.is_empty()
            || !self.dbus.is_empty()
            || !self.firmware.is_empty()
            || !self.kernel_modules.is_empty()
            || self.requires_init
    }
}

fn is_systemd_unit(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/systemd/system/")
        && [
            ".service",
            ".socket",
            ".timer",
            ".path",
            ".mount",
            ".automount",
            ".swap",
            ".target",
            ".slice",
            ".scope",
            ".device",
            ".nspawn",
            ".link",
            ".netdev",
            ".network",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn is_kernel_module(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".ko")
        || lower.ends_with(".ko.gz")
        || lower.ends_with(".ko.xz")
        || lower.ends_with(".ko.zst")
}

/// Inspects store payload files and records detected capabilities.
pub(crate) fn inspect(plan: &StorePlan) -> RuntimeCapability {
    let mut commands = BTreeSet::new();
    let mut services = BTreeSet::new();
    let mut sysusers = BTreeSet::new();
    let mut tmpfiles = BTreeSet::new();
    let mut udev = BTreeSet::new();
    let mut dbus = BTreeSet::new();
    let mut firmware = BTreeSet::new();
    let mut kernel_modules = BTreeSet::new();
    let mut requires_init = false;

    for entry in &plan.entries {
        if !entry.target.starts_with('/') {
            continue;
        }
        let target = entry.target.clone();
        let lower = target.to_ascii_lowercase();
        if entry.origin == PlanEntryOrigin::Package
            && entry.package.as_deref() == Some(plan.metadata.name.as_str())
            && matches!(
                entry.kind,
                PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
            )
            && entry.mode & 0o111 != 0
            && is_command_path(&target)
        {
            commands.insert(target.clone());
        }
        if entry.origin == PlanEntryOrigin::Package
            && entry.package.as_deref() == Some(plan.metadata.name.as_str())
            && matches!(
                entry.kind,
                PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
            )
        {
            if is_systemd_unit(&target) {
                services.insert(target.clone());
            }
            if lower.contains("/sysusers.d/") {
                sysusers.insert(target.clone());
            }
            if lower.contains("/tmpfiles.d/") {
                tmpfiles.insert(target.clone());
            }
            if lower.contains("/udev/rules.d/") {
                udev.insert(target.clone());
            }
            if lower.contains("/dbus-1/") {
                dbus.insert(target.clone());
            }
            if lower.starts_with("/lib/firmware/") || lower.starts_with("/usr/lib/firmware/") {
                firmware.insert(target.clone());
            }
            if is_kernel_module(&target) {
                kernel_modules.insert(target.clone());
            }
            if matches!(
                target.as_str(),
                "/sbin/init"
                    | "/usr/sbin/init"
                    | "/usr/lib/systemd/systemd"
                    | "/lib/systemd/systemd"
            ) {
                requires_init = true;
            }
        }
    }

    RuntimeCapability {
        commands: commands.into_iter().collect(),
        services: services.into_iter().collect(),
        sysusers: sysusers.into_iter().collect(),
        tmpfiles: tmpfiles.into_iter().collect(),
        udev: udev.into_iter().collect(),
        dbus: dbus.into_iter().collect(),
        firmware: firmware.into_iter().collect(),
        kernel_modules: kernel_modules.into_iter().collect(),
        requires_init,
    }
}

#[cfg(test)]
mod tests;
