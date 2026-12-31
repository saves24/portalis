//! Detects store payload runtime and host integration capabilities.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
    pub(crate) selinux_policy: Vec<String>,
    #[serde(default)]
    pub(crate) requires_init: bool,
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

pub(crate) fn is_selinux_policy_module(path: &str) -> bool {
    if !path.starts_with("/usr/share/selinux/") {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.starts_with("/usr/share/selinux/devel/") || lower == "/usr/share/selinux/devel" {
        return false;
    }
    [
        ".pp", ".pp.bz2", ".pp.gz", ".pp.xz", ".pp.zst", ".cil", ".cil.bz2", ".cil.gz", ".cil.xz",
        ".cil.zst",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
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
    let mut selinux_policy = BTreeSet::new();
    let mut requires_init = false;

    for entry in &plan.entries {
        if !entry.target.starts_with('/') {
            continue;
        }
        let target = entry.target.clone();
        let lower = target.to_ascii_lowercase();
        if entry.origin == PlanEntryOrigin::Package
            && entry.package.as_deref() == Some(plan.metadata.name.as_str())
            && crate::store::command_paths::is_command_entry(&entry.kind, entry.mode, &target)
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
            if is_selinux_policy_module(&target) {
                selinux_policy.insert(target.clone());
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
        selinux_policy: selinux_policy.into_iter().collect(),
        requires_init,
    }
}

