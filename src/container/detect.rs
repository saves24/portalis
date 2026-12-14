//! Detects container payload runtime and host integration capabilities.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::plan::{ContainerPlan, PlanEntryKind, PlanEntryOrigin};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RuntimeCapability {
    #[serde(default)]
    pub(crate) loaders: Vec<String>,
    #[serde(default)]
    pub(crate) library_dirs: Vec<String>,
    #[serde(default)]
    pub(crate) sonames: Vec<String>,
    #[serde(default)]
    pub(crate) library_count: usize,
    #[serde(default)]
    pub(crate) command_count: usize,
    #[serde(default)]
    pub(crate) provides_runtime: bool,
    #[serde(default)]
    pub(crate) machine: Option<u16>,
    #[serde(default)]
    pub(crate) bits: Option<u8>,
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

fn is_library_path(path: &str) -> bool {
    [
        "/lib/",
        "/lib64/",
        "/usr/lib/",
        "/usr/lib64/",
        "/usr/local/lib/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

fn is_loader_name(name: &str) -> bool {
    name.starts_with("ld-linux")
        || name.starts_with("ld-musl")
        || name == "ld64.so.1"
        || name == "ld64.so.2"
}

fn is_command_path(path: &str) -> bool {
    [
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/local/bin/",
        "/usr/local/sbin/",
        "/bin/",
        "/sbin/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

fn is_systemd_unit(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    (lower.contains("/systemd/system/") || lower.contains("/systemd/user/"))
        && [".service", ".socket", ".timer", ".path"]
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

/// Inspects container payload files and records detected capabilities.
pub(crate) fn inspect(root: &Path, plan: &ContainerPlan) -> RuntimeCapability {
    let mut loaders = BTreeSet::new();
    let mut library_dirs = BTreeSet::new();
    let mut sonames = BTreeSet::new();
    let mut library_count = 0usize;
    let mut command_count = 0usize;
    let mut commands = BTreeSet::new();
    let mut services = BTreeSet::new();
    let mut sysusers = BTreeSet::new();
    let mut tmpfiles = BTreeSet::new();
    let mut udev = BTreeSet::new();
    let mut dbus = BTreeSet::new();
    let mut firmware = BTreeSet::new();
    let mut kernel_modules = BTreeSet::new();
    let mut requires_init = false;
    let mut machine = None;
    let mut bits = None;

    for entry in &plan.entries {
        if !entry.target.starts_with('/') {
            continue;
        }
        let target = entry.target.clone();
        let lower = target.to_ascii_lowercase();
        if entry.origin == PlanEntryOrigin::Package
            && matches!(entry.kind, PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. })
            && entry.mode & 0o111 != 0
            && is_command_path(&target)
        {
            commands.insert(target.clone());
            command_count += 1;
        }
        if entry.origin == PlanEntryOrigin::Package {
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
                "/sbin/init" | "/usr/sbin/init" | "/usr/lib/systemd/systemd" | "/lib/systemd/systemd"
            ) {
                requires_init = true;
            }
        }
        if !matches!(entry.kind, PlanEntryKind::File { .. }) {
            continue;
        }
        let actual = root.join(entry.target.trim_start_matches('/'));
        let Ok(metadata) = fs::symlink_metadata(&actual) else {
            continue;
        };
        if !metadata.file_type().is_file() {
            continue;
        }
        let mode = metadata.permissions().mode() & 0o777;
        let name = entry
            .target
            .rsplit('/')
            .next()
            .unwrap_or(entry.target.as_str());
        if is_library_path(&entry.target) {
            if is_loader_name(name) && mode & 0o111 != 0 {
                loaders.insert(entry.target.clone());
                if let Some(info) = crate::elf::elf_info(&actual) {
                    machine.get_or_insert(info.machine);
                    bits.get_or_insert(info.bits);
                }
            }
            if name.contains(".so") && !is_loader_name(name) {
                library_count += 1;
                if let Some(directory) = entry.target.rsplit_once('/').map(|(dir, _)| dir) {
                    library_dirs.insert(directory.to_string());
                }
                if let Some(info) = crate::elf::elf_info(&actual) {
                    machine.get_or_insert(info.machine);
                    bits.get_or_insert(info.bits);
                    sonames.insert(info.soname.unwrap_or_else(|| name.to_string()));
                } else {
                    sonames.insert(name.to_string());
                }
            }
        }
    }

    let provides_runtime = library_count > 0 || !loaders.is_empty();
    RuntimeCapability {
        loaders: loaders.into_iter().collect(),
        library_dirs: library_dirs.into_iter().collect(),
        sonames: sonames.into_iter().collect(),
        library_count,
        command_count,
        provides_runtime,
        machine,
        bits,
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
mod tests {
    use super::*;
    use crate::container::plan::{
        ContainerPlan, PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin,
    };
    use std::os::unix::fs::PermissionsExt;

    fn entry(target: &str, mode: u32) -> PlanEntry {
        PlanEntry {
            source: std::path::PathBuf::new(),
            target: target.into(),
            host_path: None,
            mode,
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: PlanEntryOrigin::Package,
        }
    }

    #[test]
    fn detects_loaders_libraries_and_commands_from_payload() {
        let work = tempfile::tempdir().expect("tempdir");
        let root = work.path();
        let files = [
            ("usr/lib/ld-linux-aarch64.so.1", 0o755),
            ("usr/lib/libc.so.6", 0o644),
            ("usr/bin/tool", 0o755),
        ];
        let mut entries = Vec::new();
        for (path, mode) in files {
            let actual = root.join(path);
            fs::create_dir_all(actual.parent().unwrap()).expect("parent");
            fs::write(&actual, b"fixture").expect("file");
            fs::set_permissions(&actual, fs::Permissions::from_mode(mode)).expect("mode");
            entries.push(entry(&format!("/{path}"), mode));
        }
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "anything".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries,
            missing: Vec::new(),
        };
        let capability = inspect(root, &plan);
        assert_eq!(capability.loaders, vec!["/usr/lib/ld-linux-aarch64.so.1"]);
        assert_eq!(capability.library_dirs, vec!["/usr/lib"]);
        assert_eq!(capability.library_count, 1);
        assert_eq!(capability.command_count, 1);
        assert!(capability.provides_runtime);
        assert!(capability.machine.is_none());
    }

    #[test]
    fn detects_symlinked_command_names_without_canonicalizing() {
        let work = tempfile::tempdir().expect("tempdir");
        let mut file = entry("/usr/bin/busybox", 0o755);
        file.origin = PlanEntryOrigin::Package;
        let mut link = entry("/usr/bin/ls", 0o777);
        link.kind = PlanEntryKind::Symlink {
            target: "/usr/bin/busybox".into(),
        };
        link.origin = PlanEntryOrigin::Package;
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "busybox".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![file, link],
            missing: Vec::new(),
        };
        let capability = inspect(work.path(), &plan);
        assert!(capability.commands.iter().any(|path| path == "/usr/bin/ls"));
        assert!(capability.commands.iter().any(|path| path == "/usr/bin/busybox"));
        assert_eq!(capability.command_count, 2);
    }

    #[test]
    fn detects_system_integration_capabilities_from_payload() {
        let work = tempfile::tempdir().expect("tempdir");
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "anything".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![
                entry("/usr/lib/systemd/system/demo.service", 0o644),
                entry("/usr/lib/sysusers.d/demo.conf", 0o644),
                entry("/usr/lib/tmpfiles.d/demo.conf", 0o644),
                entry("/usr/lib/udev/rules.d/99-demo.rules", 0o644),
                entry("/usr/share/dbus-1/system.d/demo.conf", 0o644),
                entry("/lib/firmware/demo.bin", 0o644),
                entry("/usr/lib/modules/demo.ko", 0o644),
                entry("/usr/lib/systemd/systemd", 0o755),
            ],
            missing: Vec::new(),
        };
        let capability = inspect(work.path(), &plan);
        assert!(capability.services.iter().any(|path| path.ends_with("demo.service")));
        assert!(capability.sysusers.iter().any(|path| path.ends_with("demo.conf")));
        assert!(capability.tmpfiles.iter().any(|path| path.ends_with("demo.conf")));
        assert!(capability.udev.iter().any(|path| path.ends_with("99-demo.rules")));
        assert!(capability.dbus.iter().any(|path| path.ends_with("demo.conf")));
        assert!(capability.firmware.iter().any(|path| path.ends_with("demo.bin")));
        assert!(capability.kernel_modules.iter().any(|path| path.ends_with("demo.ko")));
        assert!(capability.requires_init);
        assert!(capability.host_integration_required());
    }

    #[test]
    fn detects_real_glibc_sonames_and_machine() {
        let (loader, libc) = if cfg!(target_arch = "aarch64") {
            ("/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", "/lib/aarch64-linux-gnu/libc.so.6")
        } else if cfg!(target_arch = "x86_64") {
            ("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/libc.so.6")
        } else {
            return;
        };
        if !Path::new(loader).is_file() || !Path::new(libc).is_file() {
            return;
        }
        let work = tempfile::tempdir().expect("tempdir");
        let root = work.path();
        fs::create_dir_all(root.join("lib")).expect("lib");
        fs::copy(loader, root.join("lib/ld-linux-test.so.1")).expect("loader");
        fs::copy(libc, root.join("lib/libc.so.6")).expect("libc");
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "anything".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![
                entry("/lib/ld-linux-test.so.1", 0o755),
                entry("/lib/libc.so.6", 0o644),
            ],
            missing: Vec::new(),
        };
        let capability = inspect(root, &plan);
        assert!(capability.sonames.contains(&"libc.so.6".to_string()));
        assert!(capability.machine.is_some());
        assert!(capability.bits.is_some());
    }
    #[test]
    fn ignores_system_capabilities_from_host_dependency_entries() {
        let work = tempfile::tempdir().expect("tempdir");
        let mut service = entry("/usr/lib/systemd/system/host-dep.service", 0o644);
        service.origin = PlanEntryOrigin::Host;
        let mut sysusers = entry("/usr/lib/sysusers.d/host-dep.conf", 0o644);
        sysusers.origin = PlanEntryOrigin::Host;
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![service, sysusers],
            missing: Vec::new(),
        };
        let capability = inspect(work.path(), &plan);
        assert!(capability.services.is_empty());
        assert!(capability.sysusers.is_empty());
        assert!(!capability.host_integration_required());
    }

}
